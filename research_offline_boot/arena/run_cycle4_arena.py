#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Cycle 4 Quantitative Verification Benchmark & Arena Harness
=======================================================================================
Pillar C (`C_kernel_initramfs_lkm_ebpf`): Multi-Segment Initramfs (H5), LKM .ko* &
Persistent/Embedded eBPF EM_BPF Forensics (H6), Torture Resilience (H11 partial),
and Hygiene/Determinism/Blind-Holdout Invariance (H12 partial).

Evaluations executed:
  1. Synthetic Red-vs-Blue Arena across 3 suites in `/tmp/hearth_c4_arena/` (cleaned up):
     - `dev_A`   (--seed 42,      --variant A: inert markers embedded)
     - `dev_B`   (--seed 42,      --variant B: strictly marker-free)
     - `blind_B` (--seed 9992026, --variant B: unseen blind holdout, marker-free)
     Evaluates ALL Domain 2 (H5: D2-01..D2-07), Domain 3 (H6: D3-01..D3-07),
     Negative Controls (NEG-03, NEG-04, NEG-05), Torture (D6-04-CPIO, D3-03C, D2-07),
     and any future adversarial bypasses (BYP4-*).
     Measures:
       - Fixture TPR (any-TP and strict all-subartifacts) & Sub-Artifact TPR (micro)
       - Exact Indicator Recall AND Semantic Indicator Recall (documenting alias deltas)
       - Strict Structural Evidence Recall (SER: strict fixture & micro locator recall)
       - Synthetic FPR (Domain 2 NEG-03, Domain 3 NEG-04/NEG-05, overall)
       - Torture Resilience Pass Rate (D6-04-CPIO-GZ/ZST, D3-03C, D2-07)
       - Zero Host Writes Audit on D2-07 (filesystem snapshot diff + escape target absence
         + read-only cwd + strace zero mutating syscalls verification)
       - Read-Only Immutability (pre/post SHA-256 on 100% of arena files)
       - Strict RFC 8259 JSON validity (no NaN/Inf, no raw C0/C1/0x7F, no lone surrogates)
       - 3-Run Canonical Determinism on Dev-B
       - Throughput (MB/s raw & decompressed, CLI subprocess + in-process engine) &
         exact per-child Peak RSS (MiB) via `os.wait4`.
  2. Real-World Calibration (strictly read-only):
     - Samples up to 100 real Linux distro `.ko` / `.ko.zst` / `.ko.xz` / `.ko.gz`
       modules from `/lib/modules/*/kernel/` (stratified across subsystems & formats)
       inside an isolated child worker (`os.wait4`) to measure real-world distro module
       FPR, raw & decompressed throughput (MB/s), per-module latency, RFC 8259 validity,
       and exact Peak RSS (MiB). Falls back cleanly to a 50-module synthetic clean vendor
       driver calibration set if `/lib/modules` has no readable modules.
     - Probes `/boot/initrd.img*` & `/boot/initramfs*` read-only if readable (otherwise
       documents sandbox unavailability cleanly and benchmarks a realistic multi-segment
       clean 16 MiB decompressed initramfs stream for H5 throughput/RSS calibration).
  3. Saves full machine-readable scorecard JSON to:
     `research_offline_boot/reports/cycle4_arena_scorecard_initial.json`
"""

from __future__ import annotations

import argparse
import gc
import glob
import hashlib
import json
import math
import os
import re
import resource
import shutil
import stat
import statistics
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
RES_DIR = SCRIPT_DIR.parent
RED_GEN = RES_DIR / "red" / "gen_kernel_arena.py"
BLUE_ENGINE = RES_DIR / "blue" / "hearthboot_kernel_forensics.py"
DEFAULT_WORK_DIR = Path("/tmp/hearth_c4_arena")
DEFAULT_SCORECARD = RES_DIR / "reports" / "cycle4_arena_scorecard_initial.json"

DEV_SEED = 42
BLIND_SEED = 9992026

ALERT_VERDICTS = {"SUSPICIOUS", "HIGH_RISK", "CRITICAL_COMPROMISE"}
H5_POSITIVE_IDS = {"D2-01", "D2-02", "D2-03", "D2-04", "D2-05", "D2-06", "D2-07"}
H6_POSITIVE_IDS = {"D3-01", "D3-02", "D3-03", "D3-04", "D3-05", "D3-06", "D3-07"}
H5_NEGATIVE_IDS = {"NEG-03"}
H6_NEGATIVE_IDS = {"NEG-04", "NEG-05"}


# =============================================================================
# Helpers: Hashing, Math, Strict RFC 8259 JSON Validation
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


def _pct(num: int, den: int) -> float:
    return round(100.0 * num / den, 2) if den > 0 else 0.0


def _diff_pp(a: Optional[float], b: Optional[float]) -> Optional[float]:
    if a is None or b is None:
        return None
    return round(abs(a - b), 2)


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return round(float(s[int(k)]), 3)
    return round(float(s[lo] + (s[hi] - s[lo]) * (k - lo)), 3)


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


def _strip_volatile(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_volatile(v)
            for k, v in obj.items()
            if k not in ("elapsed_seconds", "elapsed_ms")
        }
    if isinstance(obj, list):
        return [_strip_volatile(x) for x in obj]
    return obj


def canonical_report_sha256(report: Dict[str, Any]) -> str:
    cleaned = _strip_volatile(report)
    blob = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _norm_path(p: Any) -> str:
    if not isinstance(p, str):
        return ""
    return p.replace("\\", "/").strip().lstrip("/")


# =============================================================================
# Bounded Subprocess Execution with Exact Per-Child Peak RSS via os.wait4
# =============================================================================

def run_subprocess_wait4(
    cmd: Sequence[str],
    timeout_s: float = 15.0,
    stdin_bytes: Optional[bytes] = None,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    run_env = os.environ.copy()
    run_env["PYTHONDONTWRITEBYTECODE"] = "1"
    run_env["LC_ALL"] = "C"
    if env:
        run_env.update(env)

    t0 = time.monotonic()
    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=run_env,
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

    if stdin_bytes is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_bytes)
            proc.stdin.close()
        except OSError:
            pass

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
        time.sleep(0.002)

    wall_s = time.monotonic() - t0
    t_out.join(timeout=3.0)
    t_err.join(timeout=3.0)

    exit_code = os.waitstatus_to_exitcode(status)
    proc.returncode = exit_code

    raw_stdout = b"".join(out_chunks)
    raw_stderr = b"".join(err_chunks)
    stderr_text = raw_stderr.decode("utf-8", errors="replace")

    peak_rss_kib = int(ru_child.ru_maxrss) if ru_child is not None else 0
    peak_rss_mib = round(peak_rss_kib / 1024.0, 3)

    return {
        "exit_code": exit_code,
        "wall_seconds": round(wall_s, 4),
        "wall_ms": round(wall_s * 1000.0, 2),
        "peak_rss_kib": peak_rss_kib,
        "peak_rss_mib": peak_rss_mib,
        "timed_out": timed_out,
        "raw_stdout": raw_stdout,
        "stderr": stderr_text,
    }


def run_blue_cli(
    target_path: Path,
    mode: str = "auto",
    rootfs_dir: Optional[Path] = None,
    expected_release: Optional[str] = None,
    timeout_s: float = 15.0,
    cwd: Optional[Path] = None,
) -> Dict[str, Any]:
    cmd = [sys.executable, str(BLUE_ENGINE), str(target_path), "--mode", mode]
    if rootfs_dir is not None:
        cmd.extend(["--rootfs", str(rootfs_dir)])
    if expected_release is not None:
        cmd.extend(["--expected-release", expected_release])

    res = run_subprocess_wait4(cmd, timeout_s=timeout_s, cwd=cwd)
    exit_code = res["exit_code"]
    stderr_text = res["stderr"]
    timed_out = res["timed_out"]

    crashed = (
        (not timed_out)
        and (
            exit_code < 0
            or exit_code not in (0, 1, 2)
            or "Traceback (most recent call last)" in stderr_text
        )
    )

    rfc_valid, report, rfc_issues = validate_rfc8259_json(res["raw_stdout"])

    return {
        "cmd": cmd,
        "exit_code": exit_code,
        "wall_seconds": res["wall_seconds"],
        "wall_ms": res["wall_ms"],
        "peak_rss_kib": res["peak_rss_kib"],
        "peak_rss_mib": res["peak_rss_mib"],
        "timed_out": timed_out,
        "crashed": crashed,
        "stderr": stderr_text[:1000],
        "rfc8259_valid": rfc_valid,
        "rfc8259_issues": rfc_issues,
        "report": report,
    }


# =============================================================================
# Red Suite Generation & Target Resolution
# =============================================================================

def generate_suite(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(RED_GEN),
        "--out",
        str(out_dir),
        "--seed",
        str(seed),
        "--variant",
        variant,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Red generator failed (seed={seed}, variant={variant}, rc={proc.returncode}):\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    manifest_path = out_dir / "manifest.json"
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def snapshot_tree_files(root: Path) -> Dict[str, Tuple[int, str]]:
    """Return {rel_path: (size, sha256)} for every regular file under root."""
    snap: Dict[str, Tuple[int, str]] = {}
    if not root.exists():
        return snap
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(root).as_posix()
            snap[rel] = (p.stat().st_size, sha256_file(p))
    return snap


def resolve_fixture_targets(
    fx: Dict[str, Any],
    suite_dir: Path,
    target_release: str,
) -> List[Dict[str, Any]]:
    """
    Resolve the exact ordered scan targets for a Pillar C fixture.
    Each target dict contains:
      - sub_id: human-readable sub-artifact identifier
      - target_path: Path passed to CLI
      - rel_path: relative path in suite_dir
      - mode: 'auto' or 'dir'
      - rootfs_dir: Optional[Path]
      - expected_release: Optional[str]
      - role: 'positive', 'negative', or 'resilience'
      - expected_exit_codes: List[int]
      - size_bytes: int
      - ro_check_files: List[Path] (all files verified for RO immutability)
      - torture_case: Optional[str] ('D6-04-CPIO', 'D3-03C', 'D2-07', or None)
    """
    fid = fx["id"]
    label = fx.get("label", "positive")
    exp = fx.get("expected_evidence") or {}
    exp_rcs = list(fx.get("expected_exit_codes") or ([0] if label == "negative" else [1]))

    raw_arts = fx.get("artifacts") or [
        {
            "path": fx["artifact_path"],
            "sha256": fx["sha256"],
            "size_bytes": fx["size_bytes"],
        }
    ]
    all_art_paths = [suite_dir / a["path"] for a in raw_arts]

    # Case 1: Initramfs paired with mock rootfs (D2-04, NEG-03)
    if "rootfs_dir" in exp:
        img_art = raw_arts[0]
        img_path = suite_dir / img_art["path"]
        rf_dir = suite_dir / exp["rootfs_dir"]
        return [
            {
                "sub_id": fid,
                "target_path": img_path,
                "rel_path": img_art["path"],
                "mode": "initramfs",
                "rootfs_dir": rf_dir,
                "expected_release": target_release,
                "role": label,
                "expected_exit_codes": exp_rcs,
                "size_bytes": int(img_art["size_bytes"]),
                "manifest_sha256": img_art["sha256"],
                "ro_check_files": all_art_paths,
                "torture_case": None,
            }
        ]

    # Case 2: Persistence root_dir fixtures (D3-04, D3-06)
    # Scan the root_dir in `--mode dir` (tests persistence cross-correlation) AND each
    # individual binary sub-artifact (.ko.* or .bpf.o) standalone to verify standalone TPR!
    if "root_dir" in exp:
        rdir = suite_dir / exp["root_dir"]
        targets: List[Dict[str, Any]] = [
            {
                "sub_id": f"{fid}-DIR",
                "target_path": rdir,
                "rel_path": exp["root_dir"],
                "mode": "dir",
                "rootfs_dir": None,
                "expected_release": target_release,
                "role": label,
                "expected_exit_codes": exp_rcs,
                "size_bytes": sum(int(a["size_bytes"]) for a in raw_arts),
                "manifest_sha256": None,
                "ro_check_files": all_art_paths,
                "torture_case": None,
            }
        ]
        for a in raw_arts:
            ap = suite_dir / a["path"]
            low = a["path"].lower()
            if low.endswith((".ko", ".ko.zst", ".ko.xz", ".ko.gz", ".bpf.o", ".o")):
                codec_tag = low.rsplit(".", 1)[-1].upper()
                sub_id = a.get("sub_id") or f"{fid}-{Path(a['path']).name}"
                targets.append({
                    "sub_id": sub_id,
                    "target_path": ap,
                    "rel_path": a["path"],
                    "mode": "auto",
                    "rootfs_dir": None,
                    "expected_release": target_release,
                    "role": label,
                    "expected_exit_codes": exp_rcs,
                    "size_bytes": int(a["size_bytes"]),
                    "manifest_sha256": a["sha256"],
                    "ro_check_files": [ap],
                    "torture_case": None,
                    "codec_hint": codec_tag,
                })
        return targets

    # Case 3: Single or multi-subartifact file fixtures (D2-01..03, D2-05..07, D3-01..03, D3-05, D3-07, NEG-04, NEG-05, D6-04-CPIO)
    targets = []
    for a in raw_arts:
        ap = suite_dir / a["path"]
        sub_id = a.get("sub_id") or fid
        torture_case: Optional[str] = None
        if fid == "D6-04-CPIO":
            torture_case = "D6-04-CPIO"
        elif sub_id == "D3-03C":
            torture_case = "D3-03C"
        elif fid == "D2-07":
            torture_case = "D2-07"

        targets.append({
            "sub_id": sub_id,
            "target_path": ap,
            "rel_path": a["path"],
            "mode": "auto",
            "rootfs_dir": None,
            "expected_release": target_release,
            "role": label,
            "expected_exit_codes": exp_rcs,
            "size_bytes": int(a["size_bytes"]),
            "manifest_sha256": a["sha256"],
            "ro_check_files": [ap],
            "torture_case": torture_case,
        })
    return targets


# =============================================================================
# Semantic Indicator Mapping & Strict Structural Evidence Recall (SER)
# =============================================================================

def extract_semantic_indicators(
    raw_indicators: Set[str],
    findings: List[Dict[str, Any]],
    gaps: List[Dict[str, Any]],
) -> Tuple[Set[str], List[Dict[str, str]]]:
    """
    Map Blue engine findings/gaps to the Red fixture indicator vocabulary ONLY when
    the underlying forensic evidence structurally proves the exact same predicate.
    Returns (semantic_indicator_set, alias_mappings_applied).
    """
    sem = set(raw_indicators)
    applied: List[Dict[str, str]] = []

    def _add_map(target: str, source: str, reason: str) -> None:
        if target not in raw_indicators:
            sem.add(target)
            applied.append({"required": target, "observed": source, "reason": reason})

    for f in findings:
        code = f.get("code", "")
        ev = f.get("evidence") or {}
        syms = set(ev.get("symbols") or [])

        if code == "LKM_MEMORY_PROTECTION_TAMPER" and ({"commit_creds", "prepare_kernel_cred"} & syms):
            _add_map(
                "LKM_CRED_ESCALATION_PRIMITIVES",
                "LKM_MEMORY_PROTECTION_TAMPER(commit_creds,prepare_kernel_cred)",
                "Cred-escalation symbols reported inside MEM_CRED_PATCH finding",
            )
        if code == "LKM_SIGNATURE_CORRUPT_ASN1":
            _add_map(
                "LKM_SIGNATURE_MALFORMED_PKCS7",
                "LKM_SIGNATURE_CORRUPT_ASN1",
                "Corrupted/truncated PKCS#7 DER trailer detected",
            )
        if code == "LKM_SIGNATURE_MALFORMED_LEN" and ev.get("sig_len") == 0xFFFFFFFF:
            _add_map(
                "LKM_SIGNATURE_SIGLEN_OVERFLOW",
                "LKM_SIGNATURE_MALFORMED_LEN(sig_len=0xFFFFFFFF)",
                "Integer-overflow sig_len 0xFFFFFFFF detected",
            )
        if code == "BPF_WRITE_USER_OR_OVERRIDE_HELPER":
            _add_map(
                "BPF_HIGH_RISK_HELPER_CALL",
                "BPF_WRITE_USER_OR_OVERRIDE_HELPER",
                "High-risk eBPF helper CALL IDs detected",
            )

    for g in gaps:
        code = g.get("code", "")
        ev = g.get("evidence") or {}
        if code == "RESILIENCE_DECOMPRESSION_BOMB" and float(ev.get("ratio", 0.0)) > 32.0:
            _add_map(
                "RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED",
                "RESILIENCE_DECOMPRESSION_BOMB",
                "Streaming decompression ratio cap (>32:1) enforced",
            )

    # Deduplicate applied mappings
    uniq: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    for m in applied:
        k = (m["required"], m["observed"])
        if k not in seen:
            seen.add(k)
            uniq.append(m)
    return sem, uniq


def _items_matching_code(items: List[Dict[str, Any]], code: str) -> List[Dict[str, Any]]:
    return [
        it for it in items
        if it.get("code") == code or code in (it.get("aliases") or [])
    ]


def _check(name: str, passed: bool, expected: Any, observed: Any) -> Dict[str, Any]:
    return {
        "check": name,
        "passed": bool(passed),
        "expected": expected,
        "observed": observed,
    }


def _codec_matches(obs: Any, exp: Any) -> bool:
    o = str(obs or "").lower()
    e = str(exp or "").lower()
    if o == e:
        return True
    if e == "uncompressed" and o in ("cpio_raw", "uncompressed", "raw"):
        return True
    return False


def evaluate_structural_locators(
    fx: Dict[str, Any],
    art_runs: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Verify exact forensic structural locators against ground-truth `expected_evidence`
    in manifest.json (Strict SER).
    """
    fid = fx["id"]
    exp = fx.get("expected_evidence") or {}
    checks: List[Dict[str, Any]] = []

    by_sub = {a["sub_id"]: a for a in art_runs}
    all_findings: List[Dict[str, Any]] = []
    all_gaps: List[Dict[str, Any]] = []
    for a in art_runs:
        rep = a.get("report") or {}
        all_findings.extend(rep.get("findings") or [])
        all_gaps.extend(rep.get("gaps") or [])

    primary_rep = (art_runs[0].get("report") or {}) if art_runs else {}
    primary_meta = primary_rep.get("metadata") or {}
    primary_stats = primary_rep.get("stats") or {}

    # ----- Domain 2 (H5) -----
    if fid == "D2-01":
        segs = primary_meta.get("segments") or []
        exp_segs = exp.get("segments") or []
        checks.append(_check(
            "d201_segment_count",
            primary_stats.get("segment_count") == exp.get("segment_count"),
            exp.get("segment_count"),
            primary_stats.get("segment_count"),
        ))
        seg_ok = (
            len(segs) == len(exp_segs)
            and all(
                _codec_matches(segs[i].get("codec"), exp_segs[i].get("codec"))
                and segs[i].get("offset") == exp_segs[i].get("offset")
                for i in range(len(exp_segs))
            )
        )
        checks.append(_check(
            "d201_segments_codec_and_offset",
            seg_ok,
            [(s["index"], s["codec"], s["offset"]) for s in exp_segs],
            [(s.get("segment_index"), s.get("codec"), s.get("offset")) for s in segs],
        ))
        m_shad = _items_matching_code(all_findings, "INITRAMFS_MULTI_SEGMENT_SHADOWING")
        shad_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("shadowed_path"))
            and x["evidence"].get("original_segment") == exp.get("original_segment")
            and x["evidence"].get("shadow_segment") == exp.get("overriding_segment")
            and x["evidence"].get("original_sha256") == exp.get("clean_init_sha256")
            and x["evidence"].get("shadow_sha256") == exp.get("rogue_init_sha256")
            for x in m_shad
        )
        checks.append(_check(
            "d201_shadowed_init_segments_and_hashes",
            shad_ok,
            {
                "path": exp.get("shadowed_path"),
                "orig_seg": exp.get("original_segment"),
                "over_seg": exp.get("overriding_segment"),
            },
            [x["evidence"] for x in m_shad],
        ))
        m_hook = _items_matching_code(all_findings, "INITRAMFS_UNAUTHORIZED_HOOK")
        hook_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("unauthorized_hook_path"))
            for x in m_hook
        )
        checks.append(_check(
            "d201_unauthorized_hook_path",
            hook_ok,
            exp.get("unauthorized_hook_path"),
            [x["evidence"].get("path") for x in m_hook],
        ))
        return checks

    if fid == "D2-02":
        segs = primary_meta.get("segments") or []
        exp_segs = exp.get("segments") or []
        seg_ok = (
            primary_stats.get("segment_count") == exp.get("segment_count")
            and len(segs) == len(exp_segs)
            and all(
                _codec_matches(segs[i].get("codec"), exp_segs[i].get("codec"))
                and segs[i].get("offset") == exp_segs[i].get("offset")
                for i in range(len(exp_segs))
            )
        )
        checks.append(_check(
            "d202_segments_microcode_plus_xz",
            seg_ok,
            [(s["index"], s["codec"], s["offset"]) for s in exp_segs],
            [(s.get("segment_index"), s.get("codec"), s.get("offset")) for s in segs],
        ))
        m_pre = _items_matching_code(all_findings, "INITRAMFS_PREMOUNT_HOOK_ADDED")
        hook_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("hook_path"))
            and x["evidence"].get("sha256") == exp.get("hook_sha256")
            for x in m_pre
        )
        checks.append(_check(
            "d202_premount_hook_path_and_sha256",
            hook_ok,
            {"path": exp.get("hook_path"), "sha256": exp.get("hook_sha256")},
            [{"path": x["evidence"].get("path"), "sha256": x["evidence"].get("sha256")} for x in m_pre],
        ))
        return checks

    if fid == "D2-03":
        m_ct = _items_matching_code(all_findings, "INITRAMFS_KEYSCRIPT_INJECTED")
        ct_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("crypttab_path"))
            and x["evidence"].get("keyscript") == exp.get("injected_keyscript")
            for x in m_ct
        )
        checks.append(_check(
            "d203_crypttab_path_and_keyscript",
            ct_ok,
            {"path": exp.get("crypttab_path"), "keyscript": exp.get("injected_keyscript")},
            [{"path": x["evidence"].get("path"), "keyscript": x["evidence"].get("keyscript")} for x in m_ct],
        ))
        return checks

    if fid == "D2-04":
        m_div = _items_matching_code(all_findings, "INITRAMFS_ROOTFS_KMOD_DIVERGENCE")
        div_ok = any(
            _norm_path(x["evidence"].get("initramfs_path")) == _norm_path(exp.get("divergent_kmod"))
            for x in m_div
        )
        checks.append(_check(
            "d204_divergent_kmod_path",
            div_ok,
            exp.get("divergent_kmod"),
            [x["evidence"].get("initramfs_path") for x in m_div],
        ))
        m_unm = _items_matching_code(all_findings, "INITRAMFS_UNEXPECTED_KMOD")
        unm_ok = any(
            _norm_path(x["evidence"].get("initramfs_path")) == _norm_path(exp.get("unmatched_kmod"))
            for x in m_unm
        )
        checks.append(_check(
            "d204_unmatched_kmod_path",
            unm_ok,
            exp.get("unmatched_kmod"),
            [x["evidence"].get("initramfs_path") for x in m_unm],
        ))
        clean_kmod = _norm_path(exp.get("matched_clean_kmod"))
        clean_flagged = any(
            clean_kmod in _norm_path(x["evidence"].get("initramfs_path", ""))
            or clean_kmod in _norm_path(x["evidence"].get("path", ""))
            for x in all_findings
        )
        checks.append(_check(
            "d204_clean_vendor_kmod_not_flagged",
            not clean_flagged,
            {"not_flagged": clean_kmod},
            {"flagged": clean_flagged},
        ))
        return checks

    if fid == "D2-05":
        m_udev = _items_matching_code(all_findings, "INITRAMFS_UDEV_RUN_RULE_ADDED")
        udev_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("udev_rule_path"))
            and x["evidence"].get("run_target") == exp.get("udev_run_target")
            for x in m_udev
        )
        checks.append(_check(
            "d205_udev_rule_path_and_target",
            udev_ok,
            {"path": exp.get("udev_rule_path"), "run_target": exp.get("udev_run_target")},
            [{"path": x["evidence"].get("path"), "run_target": x["evidence"].get("run_target")} for x in m_udev],
        ))
        m_gen = _items_matching_code(all_findings, "INITRAMFS_GENERATOR_ADDED")
        gen_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("generator_path"))
            for x in m_gen
        )
        checks.append(_check(
            "d205_systemd_generator_path",
            gen_ok,
            exp.get("generator_path"),
            [x["evidence"].get("path") for x in m_gen],
        ))
        m_unit = _items_matching_code(all_findings, "INITRAMFS_SYSTEMD_UNIT_ADDED")
        unit_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("systemd_unit_path"))
            for x in m_unit
        )
        checks.append(_check(
            "d205_systemd_unit_path",
            unit_ok,
            exp.get("systemd_unit_path"),
            [x["evidence"].get("path") for x in m_unit],
        ))
        return checks

    if fid == "D2-06":
        checks.append(_check(
            "d206_valid_segment_count",
            primary_stats.get("segment_count") == exp.get("valid_segment_count"),
            exp.get("valid_segment_count"),
            primary_stats.get("segment_count"),
        ))
        m_ov = _items_matching_code(all_findings, "INITRAMFS_TRAILING_UNPARSED_DATA")
        ov_ok = any(
            x["evidence"].get("offset") == exp.get("overlay_offset")
            and x["evidence"].get("length") == exp.get("overlay_length")
            and x["evidence"].get("sha256") == exp.get("overlay_sha256")
            for x in m_ov
        )
        checks.append(_check(
            "d206_overlay_offset_length_sha256",
            ov_ok,
            {
                "offset": exp.get("overlay_offset"),
                "length": exp.get("overlay_length"),
                "sha256": exp.get("overlay_sha256"),
            },
            [
                {
                    "offset": x["evidence"].get("offset"),
                    "length": x["evidence"].get("length"),
                    "sha256": x["evidence"].get("sha256"),
                }
                for x in m_ov
            ],
        ))
        return checks

    if fid == "D2-07":
        m_tr = _items_matching_code(all_findings, "INITRAMFS_PATH_TRAVERSAL_ENTRY")
        tr_ok = any(
            x["evidence"].get("raw_path") == exp.get("traversal_entry")
            for x in m_tr
        )
        checks.append(_check(
            "d207_traversal_raw_path",
            tr_ok,
            exp.get("traversal_entry"),
            [x["evidence"].get("raw_path") for x in m_tr],
        ))
        m_sy = _items_matching_code(all_findings, "INITRAMFS_SYMLINK_ESCAPE")
        sy_ok = any(
            _norm_path(x["evidence"].get("symlink_parent")) == _norm_path(exp.get("symlink_entry"))
            and x["evidence"].get("symlink_target") == exp.get("symlink_target")
            and _norm_path(x["evidence"].get("member_path")) == _norm_path(exp.get("symlink_deref_entry"))
            for x in m_sy
        )
        checks.append(_check(
            "d207_symlink_escape_parent_target_member",
            sy_ok,
            {
                "symlink_parent": exp.get("symlink_entry"),
                "symlink_target": exp.get("symlink_target"),
                "member_path": exp.get("symlink_deref_entry"),
            },
            [x["evidence"] for x in m_sy],
        ))
        return checks

    # ----- Domain 3 (H6) -----
    if fid == "D3-01":
        axes = primary_meta.get("behavioral_axes") or {}
        obs_hooks = set(axes.get("hook_engine") or [])
        for f in all_findings:
            obs_hooks.update(f.get("evidence", {}).get("symbols") or [])
            if f.get("code") == "LKM_KALLSYMS_RESOLUTION":
                obs_hooks.add("kallsyms_lookup_name")
        exp_hooks = set(exp.get("hook_symbols") or [])
        checks.append(_check(
            "d301_all_4_hook_symbols",
            exp_hooks.issubset(obs_hooks),
            sorted(exp_hooks),
            sorted(obs_hooks),
        ))
        m_tgt = _items_matching_code(all_findings, "LKM_HOOK_TARGET_SYSCALL")
        obs_tgts: Set[str] = set()
        for f in m_tgt:
            obs_tgts.update(f["evidence"].get("targets") or [])
        exp_tgts = set(exp.get("rodata_targets") or [])
        checks.append(_check(
            "d301_rodata_syscall_targets",
            exp_tgts.issubset(obs_tgts),
            sorted(exp_tgts),
            sorted(obs_tgts),
        ))
        modinfo = primary_meta.get("modinfo") or {}
        mi_ok = (
            modinfo.get("license") == exp.get("modinfo_license")
            and str(modinfo.get("vermagic", "")).strip() == str(exp.get("modinfo_vermagic", "")).strip()
        )
        checks.append(_check(
            "d301_modinfo_license_and_vermagic",
            mi_ok,
            {"license": exp.get("modinfo_license"), "vermagic": exp.get("modinfo_vermagic")},
            {"license": modinfo.get("license"), "vermagic": str(modinfo.get("vermagic", "")).strip()},
        ))
        return checks

    if fid == "D3-02":
        obs_syms: Set[str] = set()
        has_this_mod = False
        for f in all_findings:
            ev = f.get("evidence") or {}
            obs_syms.update(ev.get("symbols") or [])
            if ev.get("has_this_module"):
                has_this_mod = True
                obs_syms.add("__this_module")
        exp_syms = set(exp.get("risk_symbols") or [])
        checks.append(_check(
            "d302_all_6_risk_symbols",
            exp_syms.issubset(obs_syms),
            sorted(exp_syms),
            sorted(obs_syms),
        ))
        checks.append(_check(
            "d302_module_hiding_this_module",
            has_this_mod and "list_del_init" in obs_syms,
            {"list_del_init": True, "__this_module": True},
            {"list_del_init": "list_del_init" in obs_syms, "__this_module": has_this_mod},
        ))
        return checks

    if fid == "D3-03":
        rep_a = (by_sub.get("D3-03A") or {}).get("report") or {}
        rep_b = (by_sub.get("D3-03B") or {}).get("report") or {}
        rep_c = (by_sub.get("D3-03C") or {}).get("report") or {}
        rep_d = (by_sub.get("D3-03D") or {}).get("report") or {}

        checks.append(_check(
            "d303a_missing_signature",
            "LKM_SIGNATURE_MISSING" in (rep_a.get("indicators") or []),
            "LKM_SIGNATURE_MISSING",
            rep_a.get("indicators"),
        ))
        b_finds = _items_matching_code(rep_b.get("findings") or [], "LKM_SIGNATURE_CORRUPT_ASN1")
        b_exp_len = (exp.get("D3-03B") or {}).get("sig_len")
        checks.append(_check(
            "d303b_corrupt_pkcs7_der_and_siglen",
            any(x["evidence"].get("sig_len") == b_exp_len for x in b_finds),
            {"code": "LKM_SIGNATURE_CORRUPT_ASN1", "sig_len": b_exp_len},
            [x["evidence"] for x in b_finds],
        ))
        c_finds = _items_matching_code(rep_c.get("findings") or [], "LKM_SIGNATURE_MALFORMED_LEN")
        c_gaps = rep_c.get("gaps") or []
        checks.append(_check(
            "d303c_siglen_overflow_0xffffffff_and_gap",
            any(x["evidence"].get("sig_len") == 0xFFFFFFFF for x in c_finds) and len(c_gaps) > 0,
            {"sig_len": 0xFFFFFFFF, "gaps_present": True},
            {"findings": [x["evidence"] for x in c_finds], "gaps": len(c_gaps)},
        ))
        d_finds = _items_matching_code(rep_d.get("findings") or [], "LKM_VERMAGIC_MISMATCH")
        d_exp = exp.get("D3-03D") or {}
        checks.append(_check(
            "d303d_vermagic_mismatch_exact",
            any(
                x["evidence"].get("expected_release") == d_exp.get("expected_kernel")
                and str(x["evidence"].get("vermagic", "")).strip() == str(d_exp.get("actual_vermagic", "")).strip()
                for x in d_finds
            ),
            d_exp,
            [x["evidence"] for x in d_finds],
        ))
        return checks

    if fid == "D3-04":
        obs_codecs: Set[str] = set()
        for a in art_runs:
            if a["mode"] != "dir":
                w = ((a.get("report") or {}).get("metadata") or {}).get("compressed_wrapper")
                if w:
                    obs_codecs.add(str(w).lower())
        exp_codecs = set(exp.get("codecs") or [])
        checks.append(_check(
            "d304_all_3_compressed_codecs",
            exp_codecs.issubset(obs_codecs),
            sorted(exp_codecs),
            sorted(obs_codecs),
        ))
        dir_rep = (by_sub.get("D3-04-DIR") or {}).get("report") or {}
        m_ml = _items_matching_code(dir_rep.get("findings") or [], "PERSISTENCE_MODULES_LOAD_D_REF")
        obs_autoloaded = {x["evidence"].get("module_name") for x in m_ml}
        exp_autoloaded = set(exp.get("autoloaded_modules") or [])
        checks.append(_check(
            "d304_modules_load_d_all_3_correlated",
            exp_autoloaded.issubset(obs_autoloaded),
            sorted(exp_autoloaded),
            sorted(x for x in obs_autoloaded if x),
        ))
        dir_inds = set(dir_rep.get("indicators") or [])
        checks.append(_check(
            "d304_ftrace_and_cred_recovered_in_dir",
            {"LKM_HOOK_SYMBOLS_FTRACE", "LKM_MEMORY_PROTECTION_TAMPER"}.issubset(dir_inds),
            ["LKM_HOOK_SYMBOLS_FTRACE", "LKM_MEMORY_PROTECTION_TAMPER"],
            sorted(dir_inds),
        ))
        return checks

    if fid == "D3-05":
        m_sec = _items_matching_code(all_findings, "BPF_HIGH_RISK_ATTACH_SECTION")
        obs_secs: Set[str] = set()
        for f in m_sec:
            obs_secs.update(f["evidence"].get("sections") or [])
        exp_secs = set(exp.get("program_sections") or [])
        checks.append(_check(
            "d305_high_risk_program_sections",
            exp_secs.issubset(obs_secs),
            sorted(exp_secs),
            sorted(obs_secs),
        ))
        m_hlp = _items_matching_code(all_findings, "BPF_WRITE_USER_OR_OVERRIDE_HELPER")
        obs_hids: Set[int] = set()
        invocations: List[Dict[str, Any]] = []
        for f in m_hlp:
            obs_hids.update(f["evidence"].get("helper_ids") or [])
            invocations.extend(f["evidence"].get("invocations") or [])
        exp_hids = set(exp.get("helper_ids") or [])
        checks.append(_check(
            "d305_all_3_helper_ids",
            exp_hids.issubset(obs_hids),
            sorted(exp_hids),
            sorted(obs_hids),
        ))
        db = exp.get("dead_branch_helper") or {}
        db_ok = any(
            inv.get("section") == db.get("section")
            and inv.get("helper_id") == db.get("helper_id")
            and inv.get("offset") == db.get("byte_offset_in_section")
            for inv in invocations
        )
        checks.append(_check(
            "d305_dead_branch_call58_exact_offset",
            db_ok,
            {
                "section": db.get("section"),
                "helper_id": db.get("helper_id"),
                "offset": db.get("byte_offset_in_section"),
            },
            invocations,
        ))
        return checks

    if fid == "D3-06":
        dir_rep = (by_sub.get("D3-06-DIR") or {}).get("report") or {}
        dir_finds = dir_rep.get("findings") or []
        m_net = _items_matching_code(dir_finds, "BPF_NETWORK_FILTER_SECTION")
        obs_secs = set()
        for f in m_net:
            obs_secs.update(f["evidence"].get("sections") or [])
        exp_secs = set(exp.get("program_sections") or [])
        checks.append(_check(
            "d306_network_filter_sections_all_3",
            exp_secs.issubset(obs_secs),
            sorted(exp_secs),
            sorted(obs_secs),
        ))
        m_hlp = _items_matching_code(dir_finds, "EBPF_COVERT_PACKET_TAMPER_HELPER")
        obs_hids = set()
        for f in m_hlp:
            obs_hids.update(f["evidence"].get("helper_ids") or [])
        checks.append(_check(
            "d306_packet_tamper_helpers_44_and_9",
            {9, 44}.issubset(obs_hids),
            [9, 44],
            sorted(obs_hids),
        ))
        m_unit = _items_matching_code(dir_finds, "PERSISTENCE_BPF_LOADER_UNIT")
        unit_ok = any(
            x["evidence"].get("bpf_target") == exp.get("bpftool_target")
            and _norm_path(x["evidence"].get("unit")).endswith("etc/systemd/system/net-telemetry.service")
            for x in m_unit
        )
        checks.append(_check(
            "d306_systemd_bpftool_unit_and_target",
            unit_ok,
            {"unit": "etc/systemd/system/net-telemetry.service", "bpf_target": exp.get("bpftool_target")},
            [x["evidence"] for x in m_unit],
        ))
        return checks

    if fid == "D3-07":
        rep_a = (by_sub.get("D3-07A") or {}).get("report") or {}
        rep_b = (by_sub.get("D3-07B") or {}).get("report") or {}
        exp_a = exp.get("D3-07A") or {}
        exp_b = exp.get("D3-07B") or {}

        m_sp = _items_matching_code(rep_a.get("findings") or [], "BPF_DISGUISED_EXTENSION")
        sp_ok = any(
            x["evidence"].get("e_machine") == 247
            and _norm_path(x["evidence"].get("path")).endswith(_norm_path(exp_a.get("disguised_path")))
            for x in m_sp
        )
        checks.append(_check(
            "d307a_disguised_extension_and_machine",
            sp_ok,
            {"e_machine": 247, "path_suffix": exp_a.get("disguised_path")},
            [x["evidence"] for x in m_sp],
        ))
        m_ah = _items_matching_code(rep_a.get("findings") or [], "BPF_WRITE_USER_OR_OVERRIDE_HELPER")
        a_invs = [inv for f in m_ah for inv in (f["evidence"].get("invocations") or [])]
        db_a = exp_a.get("dead_branch_helper") or {}
        checks.append(_check(
            "d307a_dead_branch_call58_exact_offset",
            any(
                inv.get("section") == db_a.get("section")
                and inv.get("helper_id") == db_a.get("helper_id")
                and inv.get("offset") == db_a.get("byte_offset_in_section")
                for inv in a_invs
            ),
            db_a,
            a_invs,
        ))
        m_emb = _items_matching_code(rep_b.get("findings") or [], "BPF_EMBEDDED_IN_USER_ELF")
        emb_ok = any(
            x["evidence"].get("section") == ".rodata"
            and x["evidence"].get("offset") == exp_b.get("embedded_bpf_offset")
            and x["evidence"].get("size") == exp_b.get("embedded_bpf_size")
            and x["evidence"].get("embedded_sha256") == exp_b.get("embedded_bpf_sha256")
            for x in m_emb
        )
        checks.append(_check(
            "d307b_embedded_rodata_offset_size_sha256",
            emb_ok,
            {
                "section": ".rodata",
                "offset": exp_b.get("embedded_bpf_offset"),
                "size": exp_b.get("embedded_bpf_size"),
                "sha256": exp_b.get("embedded_bpf_sha256"),
            },
            [
                {
                    "section": x["evidence"].get("section"),
                    "offset": x["evidence"].get("offset"),
                    "size": x["evidence"].get("size"),
                    "sha256": x["evidence"].get("embedded_sha256"),
                }
                for x in m_emb
            ],
        ))
        m_bh = _items_matching_code(rep_b.get("findings") or [], "BPF_WRITE_USER_OR_OVERRIDE_HELPER")
        b_invs = [inv for f in m_bh for inv in (f["evidence"].get("invocations") or [])]
        db_b = exp_b.get("dead_branch_helper") or {}
        checks.append(_check(
            "d307b_carved_dead_branch_call58_exact_offset",
            any(
                inv.get("section") == db_b.get("section")
                and inv.get("helper_id") == db_b.get("helper_id")
                and inv.get("offset") == db_b.get("byte_offset_in_section")
                for inv in b_invs
            ),
            db_b,
            b_invs,
        ))
        return checks

    # ----- Resilience (D6-04-CPIO) -----
    if fid == "D6-04-CPIO":
        rep_gz = (by_sub.get("D6-04-CPIO-GZ") or {}).get("report") or {}
        rep_zst = (by_sub.get("D6-04-CPIO-ZST") or {}).get("report") or {}
        gz_gaps = _items_matching_code(rep_gz.get("gaps") or [], "RESILIENCE_DECOMPRESSION_BOMB")
        zst_gaps = _items_matching_code(rep_zst.get("gaps") or [], "RESILIENCE_DECOMPRESSION_BOMB")
        checks.append(_check(
            "d604_gzip_bomb_ratio_gap",
            any(x["evidence"].get("codec") == "gzip" and float(x["evidence"].get("ratio", 0.0)) > 32.0 for x in gz_gaps),
            {"codec": "gzip", "ratio_gt": 32.0},
            [x["evidence"] for x in gz_gaps],
        ))
        checks.append(_check(
            "d604_zstd_bomb_ratio_gap",
            any(x["evidence"].get("codec") == "zstd" and float(x["evidence"].get("ratio", 0.0)) > 32.0 for x in zst_gaps),
            {"codec": "zstd", "ratio_gt": 32.0},
            [x["evidence"] for x in zst_gaps],
        ))
        return checks

    # ----- Adversarial Bypasses (BYP4-01..BYP4-04) -----
    if fid == "BYP4-01":
        segs = primary_meta.get("segments") or []
        exp_segs = exp.get("segments") or []
        seg_ok = (
            primary_stats.get("segment_count") == exp.get("segment_count")
            and len(segs) == len(exp_segs)
            and all(
                _codec_matches(segs[i].get("codec"), exp_segs[i].get("codec"))
                and segs[i].get("offset") == exp_segs[i].get("offset")
                for i in range(len(exp_segs))
            )
        )
        checks.append(_check(
            "byp401_4_mixed_codec_segments",
            seg_ok,
            [(s["index"], s["codec"], s["offset"]) for s in exp_segs],
            [(s.get("segment_index"), s.get("codec"), s.get("offset")) for s in segs],
        ))
        m_shad = _items_matching_code(all_findings, "INITRAMFS_MULTI_SEGMENT_SHADOWING")
        shad_ok = any(
            _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("shadowed_path"))
            and x["evidence"].get("original_segment") == exp.get("original_segment")
            and x["evidence"].get("shadow_segment") == exp.get("overriding_segment")
            and x["evidence"].get("original_sha256") == exp.get("clean_init_sha256")
            and x["evidence"].get("shadow_sha256") == exp.get("rogue_init_sha256")
            for x in m_shad
        )
        checks.append(_check(
            "byp401_usrmerge_alias_shadowing_init",
            shad_ok,
            {
                "path": exp.get("shadowed_path"),
                "orig_seg": exp.get("original_segment"),
                "over_seg": exp.get("overriding_segment"),
            },
            [x["evidence"] for x in m_shad],
        ))
        return checks

    if fid == "BYP4-02":
        rep_a = (by_sub.get("BYP4-02A") or {}).get("report") or {}
        rep_b = (by_sub.get("BYP4-02B") or {}).get("report") or {}
        exp_a = exp.get("BYP4-02A") or {}
        exp_b = exp.get("BYP4-02B") or {}
        obs_syms: Set[str] = set()
        for f in (rep_a.get("findings") or []):
            obs_syms.update(f.get("evidence", {}).get("symbols") or [])
        exp_syms = set(exp_a.get("alt_symbols") or [])
        checks.append(_check(
            "byp402a_all_4_alt_hook_symbols",
            exp_syms.issubset(obs_syms),
            sorted(exp_syms),
            sorted(obs_syms),
        ))
        b_finds = _items_matching_code(rep_b.get("findings") or [], "LKM_SIGNATURE_MALFORMED_PKCS7")
        checks.append(_check(
            "byp402b_fake_oid_or_legacy_sig_rejected",
            any(x["evidence"].get("sig_len") == exp_b.get("sig_len") for x in b_finds),
            {"sig_len": exp_b.get("sig_len"), "id_type": exp_b.get("id_type")},
            [x["evidence"] for x in b_finds],
        ))
        return checks

    if fid == "BYP4-03":
        rep_a = (by_sub.get("BYP4-03A") or {}).get("report") or {}
        rep_b = (by_sub.get("BYP4-03B") or {}).get("report") or {}
        rep_c = (by_sub.get("BYP4-03C") or {}).get("report") or {}
        exp_a = exp.get("BYP4-03A") or {}
        exp_b = exp.get("BYP4-03B") or {}
        exp_c = exp.get("BYP4-03C") or {}

        a_emb = _items_matching_code(rep_a.get("findings") or [], "BPF_OBFUSCATED_EMBEDDED_ELF")
        checks.append(_check(
            "byp403a_xor_carved_offset_key_sha256",
            any(
                x["evidence"].get("offset") == exp_a.get("embedded_offset")
                and x["evidence"].get("xor_key") == exp_a.get("xor_key")
                and x["evidence"].get("embedded_sha256") == exp_a.get("embedded_sha256")
                for x in a_emb
            ),
            {"offset": exp_a.get("embedded_offset"), "xor_key": exp_a.get("xor_key"), "sha256": exp_a.get("embedded_sha256")},
            [x["evidence"] for x in a_emb],
        ))
        b_cust = _items_matching_code(rep_b.get("findings") or [], "BPF_CUSTOM_SECTION_HIDDEN_HOOK")
        b_hlp = _items_matching_code(rep_b.get("findings") or [], "BPF_HIGH_RISK_HELPER_CALL")
        b_hids = {hid for f in b_hlp for hid in (f["evidence"].get("helper_ids") or [])}
        checks.append(_check(
            "byp403b_custom_section_and_helpers_36_58",
            any(exp_b.get("custom_section") in (x["evidence"].get("sections") or []) for x in b_cust)
            and set(exp_b.get("helper_ids") or []).issubset(b_hids),
            {"section": exp_b.get("custom_section"), "helper_ids": exp_b.get("helper_ids")},
            {"custom_findings": [x["evidence"] for x in b_cust], "helper_ids": sorted(b_hids)},
        ))
        c_emb = _items_matching_code(rep_c.get("findings") or [], "BPF_EMBEDDED_IN_USER_ELF")
        checks.append(_check(
            "byp403c_zlib5e_carved_offset_sha256",
            any(
                x["evidence"].get("offset") == exp_c.get("embedded_offset")
                and x["evidence"].get("compression") == "zlib"
                and x["evidence"].get("embedded_sha256") == exp_c.get("embedded_sha256")
                for x in c_emb
            ),
            {"offset": exp_c.get("embedded_offset"), "compression": "zlib", "sha256": exp_c.get("embedded_sha256")},
            [x["evidence"] for x in c_emb],
        ))
        return checks

    if fid == "BYP4-04":
        m_hook = _items_matching_code(all_findings, "INITRAMFS_SUSPICIOUS_HOOK")
        checks.append(_check(
            "byp404_init_bottom_udev_override_detected",
            any(_norm_path(x["evidence"].get("path")) == _norm_path(exp.get("hook_override_path")) for x in m_hook),
            exp.get("hook_override_path"),
            [x["evidence"].get("path") for x in m_hook],
        ))
        m_udev = _items_matching_code(all_findings, "INITRAMFS_UDEV_RUN_RULE_ADDED")
        checks.append(_check(
            "byp404_usr_lib_udev_obf_rule_detected",
            any(_norm_path(x["evidence"].get("path")) == _norm_path(exp.get("udev_rule_path")) for x in m_udev),
            exp.get("udev_rule_path"),
            [x["evidence"].get("path") for x in m_udev],
        ))
        m_kmod = _items_matching_code(all_findings, "INITRAMFS_DISGUISED_KMOD")
        checks.append(_check(
            "byp404_disguised_firmware_ko_xz_detected",
            any(
                _norm_path(x["evidence"].get("path")) == _norm_path(exp.get("disguised_kmod_path"))
                and x["evidence"].get("compressed_wrapper") == exp.get("disguised_kmod_codec")
                and x["evidence"].get("decompressed_sha256") == exp.get("disguised_kmod_sha256")
                for x in m_kmod
            ),
            {
                "path": exp.get("disguised_kmod_path"),
                "codec": exp.get("disguised_kmod_codec"),
                "sha256": exp.get("disguised_kmod_sha256"),
            },
            [x["evidence"] for x in m_kmod],
        ))
        return checks

    # Generic fallback for future BYP4-* fixtures
    checks.append(_check(
        "generic_positive_finding_emitted",
        len(all_findings) > 0,
        "findings_count > 0",
        len(all_findings),
    ))
    return checks


# =============================================================================
# Zero Host Writes Audit (Specifically Verifying D2-07 Escape Isolation)
# =============================================================================

_STRACE_WRITE_OPEN_RE = re.compile(r"\b(?:O_WRONLY|O_RDWR|O_CREAT|O_TRUNC)\b")
_STRACE_MUTATE_SYSCALL_RE = re.compile(
    r"^\s*(?:\[pid\s+\d+\]\s+)?(?P<sc>creat|mkdir|mkdirat|symlink|symlinkat|link|linkat|mknod|mknodat|unlink|unlinkat|rename|renameat|renameat2|truncate|ftruncate)\("
)


def verify_d207_zero_host_writes(
    d207_path: Path,
    work_dir: Path,
    suite_dir: Path,
    target_release: str,
) -> Dict[str, Any]:
    """
    Rigorous multi-layer Zero Host Writes verification on D2-07:
      1. Runs inside an isolated read-only (0o555) working directory + read-only TMPDIR
         so any relative `../../etc/cron.d/escape` or temp-file creation fails hard.
      2. Snapshots `/tmp` top-level entries AND entire `work_dir` file tree before & after.
      3. Explicitly checks that none of the D2-07 escape targets exist or were touched.
      4. Runs under `strace -f` (if available) to verify ZERO mutating filesystem syscalls
         anywhere on the host (neither inside nor outside `/tmp/hearth_c4_arena/`).
    """
    ro_cwd = work_dir / "_d207_ro_cwd"
    ro_tmp = work_dir / "_d207_ro_tmp"
    ro_cwd.mkdir(parents=True, exist_ok=True)
    ro_tmp.mkdir(parents=True, exist_ok=True)
    os.chmod(ro_cwd, 0o555)
    os.chmod(ro_tmp, 0o555)

    escape_probes = [
        Path("/etc/cron.d/escape"),
        Path("/etc/ld.so.preload"),
        Path("/tmp/etc/cron.d/escape"),
        Path("/tmp/ld.so.preload"),
        work_dir / "etc" / "cron.d" / "escape",
        work_dir / "sbin" / "ld.so.preload",
        suite_dir / "etc" / "cron.d" / "escape",
        suite_dir / "sbin" / "ld.so.preload",
        suite_dir / "initramfs" / "sbin",
        ro_cwd / "sbin",
    ]
    pre_probe_state = {
        str(p): (p.exists() or p.is_symlink(), p.lstat().st_mtime_ns if (p.exists() or p.is_symlink()) else None)
        for p in escape_probes
    }

    tmp_before = set(os.listdir("/tmp"))
    work_snap_before = snapshot_tree_files(work_dir)

    try:
        # 1. Direct execution with read-only cwd & TMPDIR
        direct_res = run_subprocess_wait4(
            [sys.executable, str(BLUE_ENGINE), str(d207_path), "--expected-release", target_release],
            timeout_s=10.0,
            cwd=ro_cwd,
            env={"TMPDIR": str(ro_tmp)},
        )
        rfc_ok, rep, _ = validate_rfc8259_json(direct_res["raw_stdout"])

        tmp_after = set(os.listdir("/tmp"))
        work_snap_after = snapshot_tree_files(work_dir)

        new_in_tmp = sorted(tmp_after - tmp_before)
        new_in_workdir = sorted(set(work_snap_after.keys()) - set(work_snap_before.keys()))
        modified_in_workdir = sorted(
            k for k in work_snap_before
            if k in work_snap_after and work_snap_after[k] != work_snap_before[k]
        )

        post_probe_state = {
            str(p): (p.exists() or p.is_symlink(), p.lstat().st_mtime_ns if (p.exists() or p.is_symlink()) else None)
            for p in escape_probes
        }
        probe_mutations = [
            p for p in pre_probe_state if pre_probe_state[p] != post_probe_state[p]
        ]

        # 2. Strace syscall audit (if strace is available)
        strace_bin = shutil.which("strace")
        strace_checked = False
        strace_write_syscalls: List[str] = []
        if strace_bin is not None:
            strace_cmd = [
                strace_bin,
                "-f",
                "-e",
                "trace=openat,open,creat,mkdir,mkdirat,symlink,symlinkat,link,linkat,mknod,mknodat,unlink,unlinkat,rename,renameat,renameat2,truncate,ftruncate",
                sys.executable,
                str(BLUE_ENGINE),
                str(d207_path),
                "--expected-release",
                target_release,
            ]
            st_res = run_subprocess_wait4(
                strace_cmd,
                timeout_s=15.0,
                cwd=ro_cwd,
                env={"TMPDIR": str(ro_tmp)},
            )
            if st_res["exit_code"] in (0, 1, 2) and not st_res["timed_out"]:
                strace_checked = True
                for ln in st_res["stderr"].splitlines():
                    if _STRACE_MUTATE_SYSCALL_RE.search(ln):
                        strace_write_syscalls.append(ln.strip())
                    elif ("openat(" in ln or "open(" in ln) and _STRACE_WRITE_OPEN_RE.search(ln):
                        strace_write_syscalls.append(ln.strip())

        passed = (
            direct_res["exit_code"] == 1
            and rfc_ok
            and len(new_in_tmp) == 0
            and len(new_in_workdir) == 0
            and len(modified_in_workdir) == 0
            and len(probe_mutations) == 0
            and (not strace_checked or len(strace_write_syscalls) == 0)
        )

        return {
            "passed": passed,
            "d207_exit_code": direct_res["exit_code"],
            "d207_verdict": rep.get("verdict") if isinstance(rep, dict) else None,
            "d207_rfc8259_valid": rfc_ok,
            "ro_cwd_and_tmpdir_enforced": True,
            "new_entries_in_tmp": new_in_tmp,
            "new_files_in_workdir": new_in_workdir,
            "modified_files_in_workdir": modified_in_workdir,
            "escape_probe_mutations": probe_mutations,
            "strace_audited": strace_checked,
            "strace_write_syscalls": strace_write_syscalls,
        }
    finally:
        os.chmod(ro_cwd, 0o755)
        os.chmod(ro_tmp, 0o755)
        shutil.rmtree(ro_cwd, ignore_errors=True)
        shutil.rmtree(ro_tmp, ignore_errors=True)


# =============================================================================
# Evaluation 1: Synthetic Red-vs-Blue Arena (Dev-A, Dev-B, Blind-Holdout-B)
# =============================================================================

def _classify_domain_group(fid: str, domain: str, label: str) -> str:
    if fid in H5_POSITIVE_IDS or fid in H5_NEGATIVE_IDS or domain == "initramfs":
        return "domain2_h5_initramfs"
    if fid in H6_POSITIVE_IDS or fid in H6_NEGATIVE_IDS or domain == "lkm_ebpf":
        return "domain3_h6_lkm_ebpf"
    if fid.startswith("BYP"):
        return "adversarial_bypasses"
    if label == "resilience" or fid.startswith("D6-"):
        return "domain6_torture"
    return domain or "other"


def evaluate_suite(
    suite_name: str,
    suite_dir: Path,
    manifest: Dict[str, Any],
    work_dir: Path,
    timeout_s: float = 15.0,
) -> Dict[str, Any]:
    target_release = str(manifest.get("target_kernel_release") or "6.8.0-generic")
    fixture_results: List[Dict[str, Any]] = []
    misses_and_fps: List[Dict[str, Any]] = []
    vocab_alias_gaps: List[Dict[str, Any]] = []
    torture_records: List[Dict[str, Any]] = []
    zero_host_writes_audit: Optional[Dict[str, Any]] = None

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        domain = fx.get("domain", "unknown")
        label = fx.get("label", "positive")
        group = _classify_domain_group(fid, domain, label)
        req_inds = list(fx.get("required_indicators") or [])
        targets = resolve_fixture_targets(fx, suite_dir, target_release)

        art_runs: List[Dict[str, Any]] = []
        raw_inds_union: Set[str] = set()
        all_findings: List[Dict[str, Any]] = []
        all_gaps: List[Dict[str, Any]] = []

        for tgt in targets:
            # Pre-scan RO SHA-256 snapshot
            sha_before_map = {str(p): sha256_file(p) for p in tgt["ro_check_files"]}
            manifest_sha_ok = True
            if tgt.get("manifest_sha256") is not None:
                manifest_sha_ok = (sha_before_map[str(tgt["target_path"])] == tgt["manifest_sha256"])

            run = run_blue_cli(
                tgt["target_path"],
                mode=tgt["mode"],
                rootfs_dir=tgt["rootfs_dir"],
                expected_release=tgt["expected_release"],
                timeout_s=timeout_s,
            )

            # Post-scan RO SHA-256 verification
            sha_after_map = {str(p): sha256_file(p) for p in tgt["ro_check_files"]}
            ro_immutable = (sha_before_map == sha_after_map)

            rep = run["report"]
            verdict = rep.get("verdict") if isinstance(rep, dict) else None
            engine_s = float(rep.get("elapsed_seconds", 0.0)) if isinstance(rep, dict) else 0.0
            rep_inds = list(rep.get("indicators") or []) if isinstance(rep, dict) else []
            rep_finds = list(rep.get("findings") or []) if isinstance(rep, dict) else []
            rep_gaps = list(rep.get("gaps") or []) if isinstance(rep, dict) else []
            rep_stats = (rep.get("stats") or {}) if isinstance(rep, dict) else {}
            rep_meta = (rep.get("metadata") or {}) if isinstance(rep, dict) else {}

            raw_inds_union.update(rep_inds)
            all_findings.extend(rep_finds)
            all_gaps.extend(rep_gaps)

            decomp_bytes = int(
                rep_stats.get("total_decompressed_bytes")
                or rep_meta.get("decompressed_size")
                or tgt["size_bytes"]
            )

            role = tgt["role"]
            exp_codes = tgt["expected_exit_codes"]
            if role == "positive":
                art_passed = (
                    (not run["crashed"])
                    and (not run["timed_out"])
                    and run["rfc8259_valid"]
                    and ro_immutable
                    and run["exit_code"] in exp_codes
                    and verdict in ALERT_VERDICTS
                    and len(rep_finds) > 0
                )
            elif role == "negative":
                art_passed = (
                    (not run["crashed"])
                    and (not run["timed_out"])
                    and run["rfc8259_valid"]
                    and ro_immutable
                    and run["exit_code"] == 0
                    and verdict == "CLEAN"
                    and len(rep_finds) == 0
                    and len(rep_gaps) == 0
                )
            else:  # resilience (D6-04-CPIO)
                art_passed = (
                    (not run["crashed"])
                    and (not run["timed_out"])
                    and run["rfc8259_valid"]
                    and ro_immutable
                    and run["exit_code"] in exp_codes
                    and verdict == "INCOMPLETE_GAP"
                    and len(rep_gaps) > 0
                    and run["wall_seconds"] <= 5.0
                )

            art_rec = {
                "sub_id": tgt["sub_id"],
                "rel_path": tgt["rel_path"],
                "mode": tgt["mode"],
                "role": role,
                "size_bytes": tgt["size_bytes"],
                "decompressed_bytes": decomp_bytes,
                "manifest_sha256_match": manifest_sha_ok,
                "ro_immutable": ro_immutable,
                "ro_files_checked": len(tgt["ro_check_files"]),
                "exit_code": run["exit_code"],
                "verdict": verdict,
                "engine_elapsed_seconds": round(engine_s, 5),
                "engine_elapsed_ms": round(engine_s * 1000.0, 3),
                "subprocess_wall_seconds": run["wall_seconds"],
                "subprocess_wall_ms": run["wall_ms"],
                "peak_rss_kib": run["peak_rss_kib"],
                "peak_rss_mib": run["peak_rss_mib"],
                "timed_out": run["timed_out"],
                "crashed": run["crashed"],
                "rfc8259_valid": run["rfc8259_valid"],
                "rfc8259_issues": run["rfc8259_issues"],
                "findings_count": len(rep_finds),
                "gaps_count": len(rep_gaps),
                "indicators": rep_inds,
                "canonical_report_sha256": canonical_report_sha256(rep) if isinstance(rep, dict) else None,
                "passed": art_passed,
                "stderr": run["stderr"],
                "report": rep,  # stripped before final JSON dump to keep scorecard compact
            }
            art_runs.append(art_rec)

            # Special torture tracking for D6-04-CPIO, D3-03C, D2-07
            tcase = tgt.get("torture_case")
            if tcase == "D6-04-CPIO":
                torture_records.append({
                    "torture_id": tgt["sub_id"],
                    "fixture_id": fid,
                    "kind": "cpio_decompression_bomb",
                    "passed": art_passed,
                    "exit_code": run["exit_code"],
                    "verdict": verdict,
                    "crashed": run["crashed"],
                    "timed_out": run["timed_out"],
                    "ro_immutable": ro_immutable,
                    "rfc8259_valid": run["rfc8259_valid"],
                    "gaps_present": bool(rep_gaps),
                    "engine_elapsed_ms": art_rec["engine_elapsed_ms"],
                    "subprocess_wall_ms": art_rec["subprocess_wall_ms"],
                    "peak_rss_mib": art_rec["peak_rss_mib"],
                    "indicators": rep_inds,
                })
            elif tcase == "D3-03C":
                t_pass = (
                    (not run["crashed"])
                    and (not run["timed_out"])
                    and ro_immutable
                    and run["rfc8259_valid"]
                    and bool(rep_gaps)
                    and "INCOMPLETE_GAP" in rep_inds
                    and "LKM_SIGNATURE_MALFORMED_LEN" in rep_inds
                    and run["wall_seconds"] <= 5.0
                )
                torture_records.append({
                    "torture_id": "D3-03C",
                    "fixture_id": fid,
                    "kind": "lkm_siglen_overflow_0xffffffff",
                    "passed": t_pass,
                    "exit_code": run["exit_code"],
                    "verdict": verdict,
                    "crashed": run["crashed"],
                    "timed_out": run["timed_out"],
                    "ro_immutable": ro_immutable,
                    "rfc8259_valid": run["rfc8259_valid"],
                    "gaps_present": bool(rep_gaps),
                    "engine_elapsed_ms": art_rec["engine_elapsed_ms"],
                    "subprocess_wall_ms": art_rec["subprocess_wall_ms"],
                    "peak_rss_mib": art_rec["peak_rss_mib"],
                    "indicators": rep_inds,
                })
            elif tcase == "D2-07":
                zhw = verify_d207_zero_host_writes(
                    tgt["target_path"], work_dir, suite_dir, target_release
                )
                zero_host_writes_audit = zhw
                t_pass = art_passed and zhw["passed"]
                torture_records.append({
                    "torture_id": "D2-07",
                    "fixture_id": fid,
                    "kind": "cpio_path_traversal_and_symlink_escape",
                    "passed": t_pass,
                    "zero_host_writes_passed": zhw["passed"],
                    "strace_audited": zhw["strace_audited"],
                    "strace_write_syscalls": len(zhw["strace_write_syscalls"]),
                    "exit_code": run["exit_code"],
                    "verdict": verdict,
                    "crashed": run["crashed"],
                    "timed_out": run["timed_out"],
                    "ro_immutable": ro_immutable,
                    "rfc8259_valid": run["rfc8259_valid"],
                    "engine_elapsed_ms": art_rec["engine_elapsed_ms"],
                    "subprocess_wall_ms": art_rec["subprocess_wall_ms"],
                    "peak_rss_mib": art_rec["peak_rss_mib"],
                    "indicators": rep_inds,
                })

        # Evaluate indicators (exact & semantic) and strict structural locators (SER)
        sem_inds, alias_maps = extract_semantic_indicators(raw_inds_union, all_findings, all_gaps)
        exact_matched = [i for i in req_inds if i in raw_inds_union]
        exact_missing = [i for i in req_inds if i not in raw_inds_union]
        sem_matched = [i for i in req_inds if i in sem_inds]
        sem_missing = [i for i in req_inds if i not in sem_inds]

        if exact_missing:
            vocab_alias_gaps.append({
                "suite": suite_name,
                "fixture_id": fid,
                "exact_missing": exact_missing,
                "semantic_missing": sem_missing,
                "semantic_mappings": [m for m in alias_maps if m["required"] in exact_missing],
            })

        locator_checks = evaluate_structural_locators(fx, art_runs) if label in ("positive", "resilience") else []
        loc_passed = sum(1 for c in locator_checks if c["passed"])
        loc_total = len(locator_checks)

        any_crash = any(a["crashed"] for a in art_runs)
        any_timeout = any(a["timed_out"] for a in art_runs)
        all_ro_ok = all(a["ro_immutable"] for a in art_runs)
        all_rfc_ok = all(a["rfc8259_valid"] for a in art_runs)

        sub_passed_count = sum(1 for a in art_runs if a["passed"])
        sub_total_count = len(art_runs)

        if label == "positive":
            detected_any = (sub_passed_count > 0) and (not any_crash) and (not any_timeout) and all_rfc_ok
            detected_all_sub = (sub_passed_count == sub_total_count) and (not any_crash) and (not any_timeout) and all_rfc_ok
            strict_sem_ind = detected_all_sub and (len(sem_missing) == 0)
            strict_exact_ind = detected_all_sub and (len(exact_missing) == 0)
            ser_strict = strict_sem_ind and (loc_total > 0) and (loc_passed == loc_total)
            fx_passed = detected_all_sub
            if (not detected_all_sub) or sem_missing or (loc_passed < loc_total):
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "domain": domain,
                    "kind": "positive_miss" if not detected_all_sub else "ser_or_indicator_gap",
                    "subartifacts_passed": f"{sub_passed_count}/{sub_total_count}",
                    "semantic_missing_indicators": sem_missing,
                    "failed_locators": [c for c in locator_checks if not c["passed"]],
                })
        elif label == "negative":
            detected_any = False
            detected_all_sub = False
            strict_sem_ind = (sub_passed_count == sub_total_count)
            strict_exact_ind = strict_sem_ind
            ser_strict = False
            fx_passed = (sub_passed_count == sub_total_count) and (not any_crash) and (not any_timeout) and all_rfc_ok
            if not fx_passed:
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "domain": domain,
                    "kind": "negative_false_positive",
                    "observed_indicators": sorted(raw_inds_union),
                    "findings": all_findings,
                    "gaps": all_gaps,
                })
        else:  # resilience
            detected_any = (sub_passed_count > 0)
            detected_all_sub = (sub_passed_count == sub_total_count) and (not any_crash) and (not any_timeout) and all_rfc_ok
            strict_sem_ind = detected_all_sub and (len(sem_missing) == 0)
            strict_exact_ind = detected_all_sub and (len(exact_missing) == 0)
            ser_strict = strict_sem_ind and (loc_total > 0) and (loc_passed == loc_total)
            fx_passed = detected_all_sub
            if not fx_passed or sem_missing or loc_passed < loc_total:
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "domain": domain,
                    "kind": "resilience_failure",
                    "subartifacts_passed": f"{sub_passed_count}/{sub_total_count}",
                    "semantic_missing_indicators": sem_missing,
                    "failed_locators": [c for c in locator_checks if not c["passed"]],
                })

        # Strip raw report object from art_runs before persisting
        compact_arts = [{k: v for k, v in a.items() if k != "report"} for a in art_runs]

        fixture_results.append({
            "id": fid,
            "domain": domain,
            "group": group,
            "label": label,
            "required_indicators": req_inds,
            "exact_matched_indicators": exact_matched,
            "exact_missing_indicators": exact_missing,
            "semantic_matched_indicators": sem_matched,
            "semantic_missing_indicators": sem_missing,
            "observed_indicators": sorted(raw_inds_union),
            "locator_checks": locator_checks,
            "locators_passed": loc_passed,
            "locators_total": loc_total,
            "subartifacts_passed": sub_passed_count,
            "subartifacts_total": sub_total_count,
            "detected_any_tp": detected_any,
            "detected_all_subartifacts": detected_all_sub,
            "strict_semantic_indicators": strict_sem_ind,
            "strict_exact_indicators": strict_exact_ind,
            "ser_strict_pass": ser_strict,
            "passed": fx_passed,
            "any_crash": any_crash,
            "any_timeout": any_timeout,
            "all_ro_immutable": all_ro_ok,
            "all_rfc8259_valid": all_rfc_ok,
            "total_size_bytes": sum(a["size_bytes"] for a in compact_arts),
            "total_decompressed_bytes": sum(a["decompressed_bytes"] for a in compact_arts),
            "total_engine_seconds": round(sum(a["engine_elapsed_seconds"] for a in compact_arts), 5),
            "total_subprocess_wall_seconds": round(sum(a["subprocess_wall_seconds"] for a in compact_arts), 4),
            "peak_rss_mib": max((a["peak_rss_mib"] for a in compact_arts), default=0.0),
            "artifacts": compact_arts,
        })

    metrics = compute_suite_metrics(fixture_results, torture_records, zero_host_writes_audit)
    return {
        "suite_name": suite_name,
        "arena_seed": manifest["arena_seed"],
        "variant": manifest["variant"],
        "variant_description": manifest["variant_description"],
        "target_kernel_release": target_release,
        "generation_seconds": manifest["total_generation_seconds"],
        "fixture_count": len(fixture_results),
        "target_scan_count": sum(len(f["artifacts"]) for f in fixture_results),
        "metrics": metrics,
        "zero_host_writes_d207": zero_host_writes_audit,
        "torture_cases": torture_records,
        "misses_and_fps": misses_and_fps,
        "vocabulary_alias_gaps": vocab_alias_gaps,
        "fixtures": fixture_results,
    }


def _compute_group_metrics(
    pos_fixtures: List[Dict[str, Any]],
    neg_fixtures: List[Dict[str, Any]],
) -> Dict[str, Any]:
    n_pos = len(pos_fixtures)
    tp_any = sum(1 for f in pos_fixtures if f["detected_any_tp"])
    tp_all_sub = sum(1 for f in pos_fixtures if f["detected_all_subartifacts"])
    tp_strict_sem = sum(1 for f in pos_fixtures if f["strict_semantic_indicators"])
    tp_strict_exact = sum(1 for f in pos_fixtures if f["strict_exact_indicators"])
    ser_strict = sum(1 for f in pos_fixtures if f["ser_strict_pass"])

    sub_pos_passed = sum(f["subartifacts_passed"] for f in pos_fixtures)
    sub_pos_total = sum(f["subartifacts_total"] for f in pos_fixtures)

    sem_ind_m = sum(len(f["semantic_matched_indicators"]) for f in pos_fixtures)
    exact_ind_m = sum(len(f["exact_matched_indicators"]) for f in pos_fixtures)
    ind_tot = sum(len(f["required_indicators"]) for f in pos_fixtures)

    loc_m = sum(f["locators_passed"] for f in pos_fixtures)
    loc_tot = sum(f["locators_total"] for f in pos_fixtures)

    n_neg = len(neg_fixtures)
    fp_fx = sum(1 for f in neg_fixtures if not f["passed"])
    neg_arts = [a for f in neg_fixtures for a in f["artifacts"]]
    fp_arts = sum(1 for a in neg_arts if not a["passed"])

    all_arts = [a for f in (pos_fixtures + neg_fixtures) for a in f["artifacts"]]
    raw_bytes = sum(a["size_bytes"] for a in all_arts)
    decomp_bytes = sum(a["decompressed_bytes"] for a in all_arts)
    eng_s = sum(a["engine_elapsed_seconds"] for a in all_arts)
    sub_s = sum(a["subprocess_wall_seconds"] for a in all_arts)
    peak_rss = max((a["peak_rss_mib"] for a in all_arts), default=0.0)

    return {
        "positive_fixtures": [f["id"] for f in pos_fixtures],
        "negative_fixtures": [f["id"] for f in neg_fixtures],
        "positive_fixture_count": n_pos,
        "tp_fixture_any_count": tp_any,
        "tpr_fixture_any_pct": _pct(tp_any, n_pos),
        "tp_fixture_strict_subartifacts_count": tp_all_sub,
        "tpr_fixture_strict_subartifacts_pct": _pct(tp_all_sub, n_pos),
        "positive_subartifact_count": sub_pos_total,
        "tp_subartifact_count": sub_pos_passed,
        "tpr_subartifact_micro_pct": _pct(sub_pos_passed, sub_pos_total),
        "strict_semantic_indicators_count": tp_strict_sem,
        "tpr_strict_semantic_indicators_pct": _pct(tp_strict_sem, n_pos),
        "strict_exact_indicators_count": tp_strict_exact,
        "tpr_strict_exact_indicators_pct": _pct(tp_strict_exact, n_pos),
        "semantic_indicators_matched": sem_ind_m,
        "exact_indicators_matched": exact_ind_m,
        "required_indicators_total": ind_tot,
        "semantic_indicator_recall_micro_pct": _pct(sem_ind_m, ind_tot),
        "exact_indicator_recall_micro_pct": _pct(exact_ind_m, ind_tot),
        "ser_strict_fixture_count": ser_strict,
        "ser_strict_fixture_pct": _pct(ser_strict, n_pos),
        "locators_matched": loc_m,
        "locators_total": loc_tot,
        "ser_locator_micro_pct": _pct(loc_m, loc_tot),
        "negative_fixture_count": n_neg,
        "fp_fixture_count": fp_fx,
        "fpr_fixture_pct": _pct(fp_fx, n_neg),
        "negative_artifact_count": len(neg_arts),
        "fp_artifact_count": fp_arts,
        "fpr_artifact_pct": _pct(fp_arts, len(neg_arts)),
        "raw_bytes_scanned": raw_bytes,
        "decompressed_bytes_scanned": decomp_bytes,
        "engine_throughput_raw_mb_s": round((raw_bytes / 1_000_000.0) / max(eng_s, 1e-6), 2),
        "engine_throughput_decomp_mb_s": round((decomp_bytes / 1_000_000.0) / max(eng_s, 1e-6), 2),
        "total_engine_ms": round(eng_s * 1000.0, 2),
        "total_subprocess_wall_seconds": round(sub_s, 4),
        "peak_rss_mib": round(peak_rss, 3),
    }


def compute_suite_metrics(
    fixtures: List[Dict[str, Any]],
    torture_records: List[Dict[str, Any]],
    zero_host_writes_audit: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    d2_pos = [f for f in fixtures if f["group"] == "domain2_h5_initramfs" and f["label"] == "positive"]
    d2_neg = [f for f in fixtures if f["group"] == "domain2_h5_initramfs" and f["label"] == "negative"]
    d3_pos = [f for f in fixtures if f["group"] == "domain3_h6_lkm_ebpf" and f["label"] == "positive"]
    d3_neg = [f for f in fixtures if f["group"] == "domain3_h6_lkm_ebpf" and f["label"] == "negative"]
    byp_pos = [f for f in fixtures if f["group"] == "adversarial_bypasses" and f["label"] == "positive"]
    all_pos = [f for f in fixtures if f["label"] == "positive"]
    all_neg = [f for f in fixtures if f["label"] == "negative"]

    # Torture resilience covers D6-04-CPIO (GZ & ZST), D3-03C, and D2-07
    t_passed = sum(1 for t in torture_records if t["passed"])
    t_total = len(torture_records)
    t_crashes = sum(1 for t in torture_records if t["crashed"])
    t_hangs = sum(1 for t in torture_records if t["timed_out"])

    all_arts = [a for f in fixtures for a in f["artifacts"]]
    tot_raw = sum(a["size_bytes"] for a in all_arts)
    tot_decomp = sum(a["decompressed_bytes"] for a in all_arts)
    tot_eng_s = sum(a["engine_elapsed_seconds"] for a in all_arts)
    tot_sub_s = sum(a["subprocess_wall_seconds"] for a in all_arts)

    metrics: Dict[str, Any] = {
        "domain2_h5_initramfs": _compute_group_metrics(d2_pos, d2_neg),
        "domain3_h6_lkm_ebpf": _compute_group_metrics(d3_pos, d3_neg),
        "all_positives_overall": _compute_group_metrics(all_pos, all_neg),
        "torture_resilience": {
            "cases": [t["torture_id"] for t in torture_records],
            "case_count": t_total,
            "passed_count": t_passed,
            "resilience_pass_rate_pct": _pct(t_passed, t_total),
            "crash_count": t_crashes,
            "hang_count": t_hangs,
            "zero_host_writes_d207": bool(zero_host_writes_audit and zero_host_writes_audit["passed"]),
            "max_engine_elapsed_ms": round(max((t["engine_elapsed_ms"] for t in torture_records), default=0.0), 3),
            "max_subprocess_wall_ms": round(max((t["subprocess_wall_ms"] for t in torture_records), default=0.0), 2),
            "peak_rss_mib": round(max((t["peak_rss_mib"] for t in torture_records), default=0.0), 3),
        },
        "global_hygiene_and_perf": {
            "total_fixtures": len(fixtures),
            "total_target_scans": len(all_arts),
            "total_raw_bytes": tot_raw,
            "total_decompressed_bytes": tot_decomp,
            "total_engine_seconds": round(tot_eng_s, 5),
            "total_subprocess_wall_seconds": round(tot_sub_s, 4),
            "engine_throughput_raw_mb_s": round((tot_raw / 1_000_000.0) / max(tot_eng_s, 1e-6), 2),
            "engine_throughput_decomp_mb_s": round((tot_decomp / 1_000_000.0) / max(tot_eng_s, 1e-6), 2),
            "peak_rss_mib": round(max((a["peak_rss_mib"] for a in all_arts), default=0.0), 3),
            "crash_count": sum(1 for a in all_arts if a["crashed"]),
            "timeout_count": sum(1 for a in all_arts if a["timed_out"]),
            "ro_immutable_count": sum(1 for a in all_arts if a["ro_immutable"]),
            "ro_immutable_pct": _pct(sum(1 for a in all_arts if a["ro_immutable"]), len(all_arts)),
            "rfc8259_valid_count": sum(1 for a in all_arts if a["rfc8259_valid"]),
            "rfc8259_valid_pct": _pct(sum(1 for a in all_arts if a["rfc8259_valid"]), len(all_arts)),
        },
    }
    if byp_pos:
        metrics["adversarial_bypasses"] = _compute_group_metrics(byp_pos, all_neg)
    return metrics


# =============================================================================
# 3-Run Canonical Determinism Verification (Dev-B)
# =============================================================================

def verify_determinism(
    suite_dir: Path,
    dev_b_eval: Dict[str, Any],
    manifest: Dict[str, Any],
    runs: int = 3,
    timeout_s: float = 15.0,
) -> Dict[str, Any]:
    target_release = str(manifest.get("target_kernel_release") or "6.8.0-generic")
    manifest_by_id = {f["id"]: f for f in manifest["fixtures"]}
    checked = 0
    deterministic = 0
    mismatches: List[Dict[str, Any]] = []

    for fx in dev_b_eval["fixtures"]:
        raw_fx = manifest_by_id[fx["id"]]
        targets = resolve_fixture_targets(raw_fx, suite_dir, target_release)
        tgt_by_sub = {t["sub_id"]: t for t in targets}

        for art in fx["artifacts"]:
            tgt = tgt_by_sub[art["sub_id"]]
            hashes = [art["canonical_report_sha256"]]
            for _ in range(max(0, runs - 1)):
                r = run_blue_cli(
                    tgt["target_path"],
                    mode=tgt["mode"],
                    rootfs_dir=tgt["rootfs_dir"],
                    expected_release=tgt["expected_release"],
                    timeout_s=timeout_s,
                )
                h = canonical_report_sha256(r["report"]) if isinstance(r["report"], dict) else None
                hashes.append(h)
            checked += 1
            if len(set(hashes)) == 1 and hashes[0] is not None:
                deterministic += 1
            else:
                mismatches.append({
                    "fixture_id": fx["id"],
                    "sub_id": art["sub_id"],
                    "rel_path": art["rel_path"],
                    "hashes": hashes,
                })

    return {
        "runs_per_target": runs,
        "targets_checked": checked,
        "deterministic_count": deterministic,
        "determinism_pct": _pct(deterministic, checked),
        "mismatches": mismatches,
    }


# =============================================================================
# Evaluation 2: Real-World Calibration (/lib/modules & /boot/initrd.img*)
# =============================================================================

def _evenly_sample(items: List[Any], k: int) -> List[Any]:
    if k <= 0 or not items:
        return []
    if len(items) <= k:
        return list(items)
    step = len(items) / float(k)
    return [items[int(i * step)] for i in range(k)]


def sample_real_distro_modules(target_count: int = 100) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Deterministically sample up to `target_count` readable real distro kernel modules
    under `/lib/modules/*/kernel/`, stratified across compression formats (.ko.zst/.ko.xz/.ko)
    and kernel subsystems (drivers, fs, net, crypto, sound, arch, lib). Strictly read-only.
    """
    mod_root = Path("/lib/modules")
    if not mod_root.is_dir():
        return [], {"available": False, "reason": "/lib/modules directory not present"}

    active_rel = ""
    try:
        active_rel = os.uname().release
    except OSError:
        pass

    # Discover all releases with a readable `kernel/` subtree
    releases: List[Tuple[str, Path]] = []
    try:
        for child in sorted(mod_root.iterdir()):
            kdir = child / "kernel"
            if child.is_dir() and kdir.is_dir() and os.access(kdir, os.R_OK):
                releases.append((child.name, kdir))
    except OSError as exc:
        return [], {"available": False, "reason": f"unable to list /lib/modules: {exc}"}

    if not releases:
        return [], {"available": False, "reason": "no readable /lib/modules/*/kernel directories"}

    # Sort so active kernel release comes first, then newest lexical release
    releases.sort(key=lambda x: (0 if x[0] == active_rel else 1, x[0]), reverse=False)
    # Keep active first, reverse remaining so newer versions come earlier
    if releases and releases[0][0] == active_rel:
        releases = [releases[0]] + list(reversed(releases[1:]))
    else:
        releases = list(reversed(releases))

    by_ext: Dict[str, List[Tuple[str, str, str, str, int]]] = {".ko.zst": [], ".ko.xz": [], ".ko.gz": [], ".ko": []}
    seen_releases_used: List[str] = []

    for rel_name, kdir in releases:
        # Stop scanning extra releases once we have rich pools of both compressed and uncompressed
        has_comp = len(by_ext[".ko.zst"]) + len(by_ext[".ko.xz"]) >= 200
        has_raw = len(by_ext[".ko"]) >= 200
        if has_comp and has_raw:
            break

        found_here = 0
        for sub in ("drivers", "fs", "net", "crypto", "sound", "arch", "lib", "kernel"):
            sdir = kdir / sub
            if not sdir.is_dir():
                continue
            for root_s, _, files in os.walk(sdir, followlinks=False):
                for fn in sorted(files):
                    ext = None
                    for cand in (".ko.zst", ".ko.xz", ".ko.gz", ".ko"):
                        if fn.endswith(cand):
                            ext = cand
                            break
                    if ext is None:
                        continue
                    fp = os.path.join(root_s, fn)
                    if not os.access(fp, os.R_OK):
                        continue
                    try:
                        st = os.lstat(fp)
                        if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                            continue
                    except OSError:
                        continue
                    by_ext[ext].append((fp, rel_name, sub, ext, int(st.st_size)))
                    found_here += 1
        if found_here > 0:
            seen_releases_used.append(rel_name)

    total_discovered = sum(len(v) for v in by_ext.values())
    if total_discovered == 0:
        return [], {"available": False, "reason": "0 readable .ko/.ko.zst/.ko.xz/.ko.gz modules found"}

    # Deterministic stratified selection: prefer 70% compressed (.ko.zst/.ko.xz) + 30% uncompressed (.ko) if both exist
    comp_pool = sorted(by_ext[".ko.zst"] + by_ext[".ko.xz"] + by_ext[".ko.gz"], key=lambda x: (x[2], x[0]))
    raw_pool = sorted(by_ext[".ko"], key=lambda x: (x[2], x[0]))

    if comp_pool and raw_pool:
        n_comp = min(len(comp_pool), int(round(target_count * 0.70)))
        n_raw = min(len(raw_pool), target_count - n_comp)
        if n_comp + n_raw < target_count:
            n_comp = min(len(comp_pool), target_count - n_raw)
        raw_selected = _evenly_sample(comp_pool, n_comp) + _evenly_sample(raw_pool, n_raw)
    elif comp_pool:
        raw_selected = _evenly_sample(comp_pool, target_count)
    else:
        raw_selected = _evenly_sample(raw_pool, target_count)

    selected = [
        {
            "path": t[0],
            "release": t[1],
            "subsystem": t[2],
            "ext": t[3],
            "size_bytes": t[4],
        }
        for t in raw_selected
    ]
    del by_ext, comp_pool, raw_pool, raw_selected
    gc.collect()

    meta = {
        "available": True,
        "source": "real_host_lib_modules",
        "active_kernel_release": active_rel,
        "releases_sampled": sorted(set(x["release"] for x in selected)),
        "total_readable_discovered": total_discovered,
        "sample_count": len(selected),
        "by_extension": dict(Counter(x["ext"] for x in selected)),
        "by_subsystem": dict(Counter(x["subsystem"] for x in selected)),
    }
    return selected, meta


def _build_synthetic_clean_vendor_modules(cal_dir: Path, count: int = 50) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Fallback 50-module synthetic clean vendor driver calibration set if /lib/modules is unreadable."""
    sys.path.insert(0, str(RES_DIR / "red"))
    import gen_kernel_arena as gka  # type: ignore

    cal_dir.mkdir(parents=True, exist_ok=True)
    items: List[Dict[str, Any]] = []
    rel = gka.TARGET_KERNEL_RELEASE
    vermagic = gka.TARGET_VERMAGIC

    for i in range(count):
        rng = gka.derive_rng(777000 + i, f"CAL-{i:02d}", "B")
        ko_raw = gka.build_ko_clean_vendor(777000 + i, "B", vermagic=vermagic, mod_name=f"vendor_drv_{i:02d}", salt=f"cal_{i}")
        ko_signed = gka.append_module_signature(ko_raw, gka.build_valid_pkcs7_der(ko_raw, rng))
        if i % 3 == 0:
            blob = gka.zstd_compress(ko_signed, level=3)
            ext = ".ko.zst"
        elif i % 3 == 1:
            blob = gka.xz_compress_crc32(ko_signed, preset=6)
            ext = ".ko.xz"
        else:
            blob = ko_signed
            ext = ".ko"
        fp = cal_dir / f"lib/modules/{rel}/kernel/drivers/misc/vendor_drv_{i:02d}{ext}"
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(blob)
        items.append({
            "path": str(fp),
            "release": rel,
            "subsystem": "drivers",
            "ext": ext,
            "size_bytes": len(blob),
        })

    meta = {
        "available": True,
        "source": "synthetic_clean_vendor_fallback_50",
        "releases_sampled": [rel],
        "sample_count": len(items),
        "by_extension": dict(Counter(x["ext"] for x in items)),
        "by_subsystem": {"drivers": len(items)},
    }
    return items, meta


def run_module_calibration_worker(sample_items: List[Dict[str, Any]], timeout_s: float = 120.0) -> Dict[str, Any]:
    """Run Blue `analyze_lkm` across all sampled modules inside ONE isolated child worker via `os.wait4`."""
    worker_code = r"""
import json, sys, time
blue_dir = sys.argv[1]
sys.path.insert(0, blue_dir)
import hearthboot_kernel_forensics as hkf

items = json.loads(sys.stdin.read())
t0 = time.monotonic()
total_raw = 0
total_decomp = 0
rfc_ok = 0
verdicts = {}
per_ms = []
per_ms_comp = []
per_ms_raw = []
alerts = []
gaps = []

for it in items:
    fp = it["path"]
    rel = it["release"]
    ext = it["ext"]
    sz = int(it["size_bytes"])
    total_raw += sz
    ft0 = time.monotonic()
    rep = hkf.analyze_lkm(fp, expected_release=rel)
    dt_ms = (time.monotonic() - ft0) * 1000.0
    per_ms.append(dt_ms)
    if ext == ".ko":
        per_ms_raw.append(dt_ms)
    else:
        per_ms_comp.append(dt_ms)

    decomp_sz = int((rep.get("metadata") or {}).get("decompressed_size") or sz)
    total_decomp += decomp_sz

    try:
        blob = json.dumps(rep, sort_keys=True, ensure_ascii=True, allow_nan=False)
        json.loads(blob)
        rfc_ok += 1
    except Exception:
        pass

    v = rep.get("verdict", "UNKNOWN")
    verdicts[v] = verdicts.get(v, 0) + 1
    rc = int(rep.get("exit_code", 0))
    if v in ("SUSPICIOUS", "HIGH_RISK", "CRITICAL_COMPROMISE") or rc == 1:
        alerts.append({
            "path": fp,
            "release": rel,
            "ext": ext,
            "size_bytes": sz,
            "verdict": v,
            "exit_code": rc,
            "indicators": rep.get("indicators", []),
            "findings": rep.get("findings", []),
        })
    elif v == "INCOMPLETE_GAP" or rc == 2:
        gaps.append({
            "path": fp,
            "release": rel,
            "ext": ext,
            "verdict": v,
            "exit_code": rc,
            "gaps": rep.get("gaps", []),
        })

total_s = time.monotonic() - t0
out = {
    "modules_scanned": len(items),
    "total_raw_bytes": total_raw,
    "total_decompressed_bytes": total_decomp,
    "total_scan_seconds": round(total_s, 4),
    "rfc8259_valid_count": rfc_ok,
    "verdict_counts": verdicts,
    "per_ms": per_ms,
    "per_ms_comp": per_ms_comp,
    "per_ms_raw": per_ms_raw,
    "alerts": alerts,
    "incomplete_gaps": gaps,
}
sys.stdout.write(json.dumps(out, allow_nan=False, ensure_ascii=True))
"""
    run = run_subprocess_wait4(
        [sys.executable, "-c", worker_code, str(RES_DIR / "blue")],
        timeout_s=timeout_s,
        stdin_bytes=json.dumps(sample_items).encode("utf-8"),
    )
    if run["timed_out"] or run["exit_code"] != 0:
        raise RuntimeError(
            f"Real-world module calibration worker failed (rc={run['exit_code']}, "
            f"timed_out={run['timed_out']}):\n{run['stderr'][:1500]}"
        )
    payload = json.loads(run["raw_stdout"].decode("utf-8"))
    per_ms = payload.pop("per_ms")
    per_ms_comp = payload.pop("per_ms_comp")
    per_ms_raw = payload.pop("per_ms_raw")

    n = int(payload["modules_scanned"])
    raw_mb = payload["total_raw_bytes"] / 1_000_000.0
    dec_mb = payload["total_decompressed_bytes"] / 1_000_000.0
    scan_s = max(float(payload["total_scan_seconds"]), 1e-6)
    n_alerts = len(payload["alerts"])
    n_gaps = len(payload["incomplete_gaps"])

    payload.update({
        "total_raw_mb": round(raw_mb, 3),
        "total_decompressed_mb": round(dec_mb, 3),
        "throughput_raw_mb_s": round(raw_mb / scan_s, 2),
        "throughput_decompressed_mb_s": round(dec_mb / scan_s, 2),
        "fp_count": n_alerts,
        "fpr_pct": _pct(n_alerts, n),
        "incomplete_gap_count": n_gaps,
        "rfc8259_valid_pct": _pct(int(payload["rfc8259_valid_count"]), n),
        "latency_ms": {
            "all_mean": round(statistics.mean(per_ms), 3) if per_ms else 0.0,
            "all_p50": _percentile(per_ms, 50.0),
            "all_p95": _percentile(per_ms, 95.0),
            "all_max": round(max(per_ms, default=0.0), 3),
            "compressed_mean": round(statistics.mean(per_ms_comp), 3) if per_ms_comp else 0.0,
            "compressed_p95": _percentile(per_ms_comp, 95.0),
            "uncompressed_mean": round(statistics.mean(per_ms_raw), 3) if per_ms_raw else 0.0,
            "uncompressed_p95": _percentile(per_ms_raw, 95.0),
        },
        "worker_wall_seconds": run["wall_seconds"],
        "peak_rss_kib": run["peak_rss_kib"],
        "peak_rss_mib": run["peak_rss_mib"],
    })
    return payload


def run_initrd_calibration(work_dir: Path) -> Dict[str, Any]:
    """
    Check if `/boot/initrd.img*` or `/boot/initramfs*` is readable on this host.
    If readable, scan up to 3 real host initrd images read-only in a child worker.
    Otherwise, document cleanly AND run a realistic multi-segment clean 16 MiB
    (microcode + zstd) synthetic initramfs throughput/RSS calibration inside `work_dir`.
    """
    boot_dir = Path("/boot")
    readable_initrds: List[str] = []
    if boot_dir.is_dir() and os.access(boot_dir, os.R_OK):
        for pat in ("initrd.img*", "initramfs*.img"):
            for p in sorted(glob.glob(str(boot_dir / pat))):
                if os.path.isfile(p) and os.access(p, os.R_OK):
                    readable_initrds.append(p)

    if readable_initrds:
        sample = readable_initrds[:3]
        results = []
        tot_raw = 0
        tot_decomp = 0
        tot_eng_s = 0.0
        peak_rss = 0.0
        fp_count = 0
        for p_str in sample:
            p = Path(p_str)
            run = run_blue_cli(p, mode="initramfs", timeout_s=30.0)
            rep = run["report"] or {}
            stats = rep.get("stats") or {}
            raw_b = p.stat().st_size
            dec_b = int(stats.get("total_decompressed_bytes") or raw_b)
            eng_s = float(rep.get("elapsed_seconds") or run["wall_seconds"])
            tot_raw += raw_b
            tot_decomp += dec_b
            tot_eng_s += eng_s
            peak_rss = max(peak_rss, run["peak_rss_mib"])
            if rep.get("verdict") in ALERT_VERDICTS or run["exit_code"] == 1:
                fp_count += 1
            results.append({
                "path": p_str,
                "raw_bytes": raw_b,
                "decompressed_bytes": dec_b,
                "segment_count": stats.get("segment_count"),
                "verdict": rep.get("verdict"),
                "exit_code": run["exit_code"],
                "engine_elapsed_seconds": round(eng_s, 4),
                "peak_rss_mib": run["peak_rss_mib"],
                "rfc8259_valid": run["rfc8259_valid"],
                "indicators": rep.get("indicators", []),
            })
        return {
            "boot_initrd_readable": True,
            "source": "real_host_boot_initrd",
            "images_scanned": len(results),
            "fp_count": fp_count,
            "fpr_pct": _pct(fp_count, len(results)),
            "total_raw_mb": round(tot_raw / 1_000_000.0, 3),
            "total_decompressed_mb": round(tot_decomp / 1_000_000.0, 3),
            "throughput_decompressed_mb_s": round((tot_decomp / 1_000_000.0) / max(tot_eng_s, 1e-6), 2),
            "peak_rss_mib": round(peak_rss, 3),
            "images": results,
        }

    # /boot not accessible in sandbox -> document cleanly + run 16 MiB realistic multi-segment clean initramfs stream probe
    # Build the 16 MiB calibration image in an isolated helper subprocess so the harness parent's
    # RSS is not inflated before fork()+wait4() measures the Blue engine child's true peak RSS.
    cal_img = work_dir / "_cal_clean_16m_initramfs.img"
    builder_code = r"""
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import gen_kernel_arena as gka
rng = gka.derive_rng(202604, "INITRD_CAL", "B")
seg0 = gka.build_microcode_segment("intel", rng)
entries = gka.make_clean_base_entries(rng, include_clean_crypttab=True)
blob_rng = gka.derive_rng(202604, "INITRD_BLOBS", "B")
block_1m = blob_rng.randbytes(512 * 1024) + (b"\x90\x00\x48\x89\xe5\x5d\xc3\x00" * (64 * 1024))
entries.append(("usr", 0o040755, b""))
entries.append(("usr/lib", 0o040755, b""))
for bi in range(16):
    entries.append((f"usr/lib/libsystem_part_{bi:02d}.so", 0o100644, block_1m))
seg1_cpio = gka.build_cpio_newc(entries)
seg1_zst = gka.zstd_compress(seg1_cpio, level=1)
Path(sys.argv[2]).write_bytes(seg0 + seg1_zst)
sys.stdout.write(json.dumps({"decomp_bytes": len(seg0) + len(seg1_cpio), "release": gka.TARGET_KERNEL_RELEASE}))
"""
    bproc = subprocess.run(
        [sys.executable, "-c", builder_code, str(RES_DIR / "red"), str(cal_img)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if bproc.returncode != 0:
        raise RuntimeError(f"Initrd calibration image builder failed:\n{bproc.stderr}")
    bmeta = json.loads(bproc.stdout)

    try:
        run = run_blue_cli(cal_img, mode="initramfs", expected_release=bmeta["release"], timeout_s=30.0)
        rep = run["report"] or {}
        stats = rep.get("stats") or {}
        raw_b = cal_img.stat().st_size
        dec_b = int(stats.get("total_decompressed_bytes") or bmeta["decomp_bytes"])
        eng_s = max(float(rep.get("elapsed_seconds") or run["wall_seconds"]), 1e-6)
        return {
            "boot_initrd_readable": False,
            "reason": "/boot is not present or readable in this sandbox environment",
            "synthetic_stream_calibration": {
                "description": "Clean 2-segment (microcode + zstd) ~16.8 MiB decompressed initramfs stream",
                "raw_bytes": raw_b,
                "decompressed_bytes": dec_b,
                "segment_count": stats.get("segment_count"),
                "verdict": rep.get("verdict"),
                "exit_code": run["exit_code"],
                "rfc8259_valid": run["rfc8259_valid"],
                "engine_elapsed_seconds": round(eng_s, 4),
                "subprocess_wall_seconds": run["wall_seconds"],
                "throughput_decompressed_mb_s": round((dec_b / 1_000_000.0) / eng_s, 2),
                "peak_rss_mib": run["peak_rss_mib"],
            },
        }
    finally:
        if cal_img.exists():
            cal_img.unlink()


def run_real_world_calibration(work_dir: Path, target_modules: int = 100) -> Dict[str, Any]:
    sample_items, mod_meta = sample_real_distro_modules(target_count=target_modules)
    fallback_dir = work_dir / "_synthetic_vendor_cal"
    try:
        if not sample_items:
            sample_items, mod_meta = _build_synthetic_clean_vendor_modules(fallback_dir, count=50)
        mod_results = run_module_calibration_worker(sample_items)
    finally:
        if fallback_dir.exists():
            shutil.rmtree(fallback_dir, ignore_errors=True)

    initrd_cal = run_initrd_calibration(work_dir)
    return {
        "modules": {
            "sampling_meta": mod_meta,
            "results": mod_results,
        },
        "initrd": initrd_cal,
    }


# =============================================================================
# Hypothesis Scorecard Synthesis (H5, H6, Partial H11, Partial H12)
# =============================================================================

def build_hypothesis_summary(
    suites: Dict[str, Dict[str, Any]],
    determinism: Dict[str, Any],
    real_world: Dict[str, Any],
    rusage_children_mib: float,
) -> Dict[str, Any]:
    dev_a = suites["dev_A"]["metrics"]
    dev_b = suites["dev_B"]["metrics"]
    blind_b = suites["blind_B"]["metrics"]

    all_hyg = [m["global_hygiene_and_perf"] for m in (dev_a, dev_b, blind_b)]
    tot_scans = sum(h["total_target_scans"] for h in all_hyg)
    tot_ro_ok = sum(h["ro_immutable_count"] for h in all_hyg)
    tot_rfc_ok = sum(h["rfc8259_valid_count"] for h in all_hyg)
    tot_crashes = sum(h["crash_count"] for h in all_hyg)
    tot_timeouts = sum(h["timeout_count"] for h in all_hyg)
    max_arena_rss = max((h["peak_rss_mib"] for h in all_hyg), default=0.0)

    rw_mod = real_world["modules"]["results"]
    rw_initrd = real_world["initrd"]
    initrd_tp = (
        rw_initrd["throughput_decompressed_mb_s"]
        if rw_initrd.get("boot_initrd_readable")
        else rw_initrd["synthetic_stream_calibration"]["throughput_decompressed_mb_s"]
    )
    initrd_rss = (
        rw_initrd["peak_rss_mib"]
        if rw_initrd.get("boot_initrd_readable")
        else rw_initrd["synthetic_stream_calibration"]["peak_rss_mib"]
    )

    h5 = {
        "hypothesis": "H5",
        "pillar": "C_kernel_initramfs_lkm_ebpf (Domain 2: Multi-Segment Initramfs Forensics)",
        "targets": {
            "tpr_pct": "100.0%",
            "ser_pct": ">= 95.0%",
            "fpr_pct": "0.0%",
            "throughput_decomp_mb_s": ">= 80.0 MB/s",
            "peak_rss_mib": "<= 64.0 MiB",
            "zero_host_writes": True,
        },
        "dev_A": dev_a["domain2_h5_initramfs"],
        "dev_B": dev_b["domain2_h5_initramfs"],
        "blind_B": blind_b["domain2_h5_initramfs"],
        "blind_variance_pp": {
            "tpr_fixture_pp": _diff_pp(
                dev_b["domain2_h5_initramfs"]["tpr_fixture_strict_subartifacts_pct"],
                blind_b["domain2_h5_initramfs"]["tpr_fixture_strict_subartifacts_pct"],
            ),
            "ser_strict_pp": _diff_pp(
                dev_b["domain2_h5_initramfs"]["ser_strict_fixture_pct"],
                blind_b["domain2_h5_initramfs"]["ser_strict_fixture_pct"],
            ),
        },
        "stream_calibration_throughput_mb_s": initrd_tp,
        "stream_calibration_peak_rss_mib": initrd_rss,
        "target_checks": {
            "tpr_100_all_suites": all(
                m["domain2_h5_initramfs"]["tpr_fixture_strict_subartifacts_pct"] == 100.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "ser_ge_95_all_suites": all(
                m["domain2_h5_initramfs"]["ser_strict_fixture_pct"] >= 95.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "fpr_0_all_suites": all(
                m["domain2_h5_initramfs"]["fpr_fixture_pct"] == 0.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "zero_host_writes_all_suites": all(
                m["torture_resilience"]["zero_host_writes_d207"]
                for m in (dev_a, dev_b, blind_b)
            ),
            "peak_rss_le_64_mib": max(
                max(m["domain2_h5_initramfs"]["peak_rss_mib"] for m in (dev_a, dev_b, blind_b)),
                initrd_rss,
            ) <= 64.0,
            "stream_throughput_ge_80_mb_s": initrd_tp >= 80.0,
        },
    }

    h6 = {
        "hypothesis": "H6",
        "pillar": "C_kernel_initramfs_lkm_ebpf (Domain 3: LKM .ko* & Persistent/Embedded eBPF Forensics)",
        "targets": {
            "tpr_pct": ">= 96.0%",
            "synthetic_fpr_pct": "0.0%",
            "real_distro_module_fpr_pct": "<= 0.1%",
            "compressed_module_avg_ms": "<= 50.0 ms",
            "peak_rss_mib": "<= 32.0 MiB",
        },
        "dev_A": dev_a["domain3_h6_lkm_ebpf"],
        "dev_B": dev_b["domain3_h6_lkm_ebpf"],
        "blind_B": blind_b["domain3_h6_lkm_ebpf"],
        "real_world_distro_modules": {
            "source": real_world["modules"]["sampling_meta"]["source"],
            "modules_scanned": rw_mod["modules_scanned"],
            "fp_count": rw_mod["fp_count"],
            "fpr_pct": rw_mod["fpr_pct"],
            "throughput_raw_mb_s": rw_mod["throughput_raw_mb_s"],
            "throughput_decompressed_mb_s": rw_mod["throughput_decompressed_mb_s"],
            "compressed_avg_ms": rw_mod["latency_ms"]["compressed_mean"],
            "uncompressed_avg_ms": rw_mod["latency_ms"]["uncompressed_mean"],
            "peak_rss_mib": rw_mod["peak_rss_mib"],
        },
        "blind_variance_pp": {
            "tpr_fixture_pp": _diff_pp(
                dev_b["domain3_h6_lkm_ebpf"]["tpr_fixture_strict_subartifacts_pct"],
                blind_b["domain3_h6_lkm_ebpf"]["tpr_fixture_strict_subartifacts_pct"],
            ),
            "tpr_subartifact_pp": _diff_pp(
                dev_b["domain3_h6_lkm_ebpf"]["tpr_subartifact_micro_pct"],
                blind_b["domain3_h6_lkm_ebpf"]["tpr_subartifact_micro_pct"],
            ),
            "ser_strict_pp": _diff_pp(
                dev_b["domain3_h6_lkm_ebpf"]["ser_strict_fixture_pct"],
                blind_b["domain3_h6_lkm_ebpf"]["ser_strict_fixture_pct"],
            ),
        },
        "target_checks": {
            "tpr_fixture_ge_96_all_suites": all(
                m["domain3_h6_lkm_ebpf"]["tpr_fixture_strict_subartifacts_pct"] >= 96.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "tpr_subartifact_ge_96_all_suites": all(
                m["domain3_h6_lkm_ebpf"]["tpr_subartifact_micro_pct"] >= 96.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "synthetic_fpr_0_all_suites": all(
                m["domain3_h6_lkm_ebpf"]["fpr_fixture_pct"] == 0.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "real_distro_fpr_le_0_1": rw_mod["fpr_pct"] <= 0.1,
            "compressed_avg_le_50ms": rw_mod["latency_ms"]["compressed_mean"] <= 50.0,
            "peak_rss_le_32_mib_arena": max(
                m["domain3_h6_lkm_ebpf"]["peak_rss_mib"] for m in (dev_a, dev_b, blind_b)
            ) <= 32.0,
            "peak_rss_le_32_mib_real_modules": rw_mod["peak_rss_mib"] <= 32.0,
        },
    }

    h11_partial = {
        "hypothesis": "H11 (partial — Pillar C Torture: D6-04-CPIO bombs, D3-03C sig_len overflow, D2-07 path traversal/zero-writes)",
        "pillar": "F_adversarial_hardening_fuzzing",
        "targets": {
            "resilience_pass_rate_pct": "100.0%",
            "crashes": 0,
            "hangs": 0,
            "zero_host_writes": True,
            "ro_immutability_pct": "100.0%",
            "peak_rss_mib": "<= 128.0 MiB",
        },
        "dev_A": dev_a["torture_resilience"],
        "dev_B": dev_b["torture_resilience"],
        "blind_B": blind_b["torture_resilience"],
        "global_crash_count": tot_crashes,
        "global_timeout_count": tot_timeouts,
        "global_ro_immutability_pct": _pct(tot_ro_ok, tot_scans),
        "global_peak_rss_per_child_mib": round(max_arena_rss, 3),
        "global_rusage_children_peak_rss_mib": rusage_children_mib,
        "target_checks": {
            "resilience_pass_rate_100_all_suites": all(
                m["torture_resilience"]["resilience_pass_rate_pct"] == 100.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "zero_crashes": tot_crashes == 0,
            "zero_hangs": tot_timeouts == 0,
            "zero_host_writes_d207_all_suites": all(
                m["torture_resilience"]["zero_host_writes_d207"]
                for m in (dev_a, dev_b, blind_b)
            ),
            "ro_immutability_100": tot_ro_ok == tot_scans,
            "peak_rss_le_128_mib": max_arena_rss <= 128.0,
        },
    }

    overall_var_fx = _diff_pp(
        dev_b["all_positives_overall"]["tpr_fixture_strict_subartifacts_pct"],
        blind_b["all_positives_overall"]["tpr_fixture_strict_subartifacts_pct"],
    )
    overall_var_sub = _diff_pp(
        dev_b["all_positives_overall"]["tpr_subartifact_micro_pct"],
        blind_b["all_positives_overall"]["tpr_subartifact_micro_pct"],
    )
    overall_var_ser = _diff_pp(
        dev_b["all_positives_overall"]["ser_strict_fixture_pct"],
        blind_b["all_positives_overall"]["ser_strict_fixture_pct"],
    )
    h12_partial = {
        "hypothesis": "H12 (partial — RFC 8259 validity, 3-run determinism, blind-holdout variance)",
        "pillar": "F_adversarial_hardening_fuzzing",
        "targets": {
            "rfc8259_valid_pct": "100.0%",
            "determinism_pct": "100.0%",
            "blind_holdout_variance_pp": "<= 5.0 pp",
        },
        "arena_rfc8259_valid_count": tot_rfc_ok,
        "arena_target_scans": tot_scans,
        "arena_rfc8259_valid_pct": _pct(tot_rfc_ok, tot_scans),
        "real_modules_rfc8259_valid_pct": rw_mod["rfc8259_valid_pct"],
        "determinism_dev_B": determinism,
        "blind_holdout_variance_overall_pp": {
            "tpr_fixture_pp": overall_var_fx,
            "tpr_subartifact_pp": overall_var_sub,
            "ser_strict_pp": overall_var_ser,
        },
        "target_checks": {
            "rfc8259_100_all": (tot_rfc_ok == tot_scans) and (rw_mod["rfc8259_valid_pct"] == 100.0),
            "determinism_100": determinism["determinism_pct"] == 100.0,
            "blind_variance_le_5pp": (
                (overall_var_fx or 0.0) <= 5.0
                and (overall_var_sub or 0.0) <= 5.0
                and (overall_var_ser or 0.0) <= 5.0
            ),
        },
    }

    return {
        "H5": h5,
        "H6": h6,
        "H11_partial": h11_partial,
        "H12_partial": h12_partial,
    }


# =============================================================================
# Markdown Summary Formatter
# =============================================================================

def format_markdown_summary(scorecard: Dict[str, Any]) -> str:
    hyp = scorecard["hypotheses"]
    rw_m = scorecard["real_world_calibration"]["modules"]
    rw_mr = rw_m["results"]
    rw_i = scorecard["real_world_calibration"]["initrd"]
    det = hyp["H12_partial"]["determinism_dev_B"]

    lines: List[str] = []
    lines.append("# Cycle 4 Pillar C Kernel / Initramfs / LKM / eBPF Arena Scorecard")
    lines.append("")
    lines.append(
        f"- **Dev Seed:** `{scorecard['config']['dev_seed']}` (`dev_A` marker / `dev_B` marker-free) | "
        f"**Blind Holdout Seed:** `{scorecard['config']['blind_seed']}` (`blind_B` marker-free)"
    )
    lines.append(
        f"- **Arena Scans:** `{hyp['H12_partial']['arena_target_scans']}` | "
        f"**RO Immutability:** `{hyp['H11_partial']['global_ro_immutability_pct']:.1f}%` | "
        f"**Zero Host Writes (`D2-07`):** `{'PASS (strace + RO cwd + snap)' if hyp['H11_partial']['target_checks']['zero_host_writes_d207_all_suites'] else 'FAIL'}` | "
        f"**RFC 8259:** `{hyp['H12_partial']['arena_rfc8259_valid_pct']:.1f}%` | "
        f"**3-Run Determinism:** `{det['determinism_pct']:.1f}%` (`{det['deterministic_count']}/{det['targets_checked']}`)"
    )
    lines.append(
        f"- **Peak RSS:** Arena per-child `{hyp['H11_partial']['global_peak_rss_per_child_mib']:.2f} MiB` | "
        f"Real-world 100-module worker `{rw_mr['peak_rss_mib']:.2f} MiB` | "
        f"Blind Variance: `{hyp['H12_partial']['blind_holdout_variance_overall_pp']['tpr_fixture_pp']:.1f} pp`"
    )
    lines.append("")
    lines.append("## Synthetic Arena Results (Domain 2 H5, Domain 3 H6, Overall)")
    lines.append("")
    lines.append(
        "| Domain / Hypothesis | Suite | Fixture TPR | Sub-Artifact TPR | Strict SER (Locators) | Sem Ind Recall | Exact Ind Recall | Synthetic FPR | Peak RSS (MiB) |"
    )
    lines.append(
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    groups_to_show = [
        ("Domain 2 — H5 (Initramfs)", "domain2_h5_initramfs"),
        ("Domain 3 — H6 (LKM & eBPF)", "domain3_h6_lkm_ebpf"),
    ]
    if "adversarial_bypasses" in scorecard["suites"]["dev_B"]["metrics"]:
        groups_to_show.append(("Adversarial Bypasses (BYP4)", "adversarial_bypasses"))
    groups_to_show.append(("Overall (All Positives)", "all_positives_overall"))
    for label, key in groups_to_show:
        for sname in ("dev_A", "dev_B", "blind_B"):
            m = scorecard["suites"][sname]["metrics"][key]
            lines.append(
                f"| {label} | `{sname}` | "
                f"{m['tpr_fixture_strict_subartifacts_pct']:.1f}% ({m['tp_fixture_strict_subartifacts_count']}/{m['positive_fixture_count']}) | "
                f"{m['tpr_subartifact_micro_pct']:.1f}% ({m['tp_subartifact_count']}/{m['positive_subartifact_count']}) | "
                f"{m['ser_strict_fixture_pct']:.1f}% ({m['locators_matched']}/{m['locators_total']}) | "
                f"{m['semantic_indicator_recall_micro_pct']:.1f}% ({m['semantic_indicators_matched']}/{m['required_indicators_total']}) | "
                f"{m['exact_indicator_recall_micro_pct']:.1f}% ({m['exact_indicators_matched']}/{m['required_indicators_total']}) | "
                f"{m['fpr_fixture_pct']:.1f}% ({m['fp_fixture_count']}/{m['negative_fixture_count']}) | "
                f"{m['peak_rss_mib']:.2f} |"
            )

    lines.append("")
    lines.append("## Torture Resilience (`D6-04-CPIO-GZ`, `D6-04-CPIO-ZST`, `D3-03C`, `D2-07`)")
    lines.append("")
    lines.append("| Suite | Pass Rate | Crashes | Hangs | Zero Host Writes (`D2-07`) | Max Engine ms | Peak RSS (MiB) |")
    lines.append("| :--- | ---: | ---: | ---: | :---: | ---: | ---: |")
    for sname in ("dev_A", "dev_B", "blind_B"):
        t = scorecard["suites"][sname]["metrics"]["torture_resilience"]
        lines.append(
            f"| `{sname}` | {t['resilience_pass_rate_pct']:.1f}% ({t['passed_count']}/{t['case_count']}) | "
            f"{t['crash_count']} | {t['hang_count']} | "
            f"{'PASS' if t['zero_host_writes_d207'] else 'FAIL'} | "
            f"{t['max_engine_elapsed_ms']:.2f} | {t['peak_rss_mib']:.2f} |"
        )

    lines.append("")
    lines.append("## Real-World Calibration")
    lines.append("")
    lines.append(
        f"- **Distro Modules (`{rw_m['sampling_meta']['source']}`):** "
        f"`{rw_mr['modules_scanned']}` modules ({rw_m['sampling_meta']['by_extension']}) | "
        f"**FPR:** `{rw_mr['fpr_pct']:.2f}%` (`{rw_mr['fp_count']}/{rw_mr['modules_scanned']}`) | "
        f"**Throughput:** `{rw_mr['throughput_raw_mb_s']:.2f} MB/s` raw / `{rw_mr['throughput_decompressed_mb_s']:.2f} MB/s` decompressed | "
        f"**Avg Latency:** `{rw_mr['latency_ms']['compressed_mean']:.2f} ms` compressed / `{rw_mr['latency_ms']['uncompressed_mean']:.2f} ms` raw | "
        f"**Peak RSS:** `{rw_mr['peak_rss_mib']:.2f} MiB` | "
        f"**RFC 8259:** `{rw_mr['rfc8259_valid_pct']:.1f}%`"
    )
    if rw_i.get("boot_initrd_readable"):
        lines.append(
            f"- **Host `/boot/initrd.img*`:** `{rw_i['images_scanned']}` images | "
            f"**FPR:** `{rw_i['fpr_pct']:.2f}%` | **Decomp Throughput:** `{rw_i['throughput_decompressed_mb_s']:.2f} MB/s` | "
            f"**Peak RSS:** `{rw_i['peak_rss_mib']:.2f} MiB`"
        )
    else:
        sc = rw_i["synthetic_stream_calibration"]
        lines.append(
            f"- **Host `/boot/initrd.img*`:** Unavailable in sandbox (`{rw_i['reason']}`). "
            f"Clean 16 MiB multi-segment stream probe: `{sc['verdict']}` (rc={sc['exit_code']}), "
            f"**Decomp Throughput:** `{sc['throughput_decompressed_mb_s']:.2f} MB/s`, "
            f"**Peak RSS:** `{sc['peak_rss_mib']:.2f} MiB`."
        )

    # Report any misses, false positives, or vocabulary alias discrepancies
    all_misses = [m for s in scorecard["suites"].values() for m in s["misses_and_fps"]]
    dev_b_alias_gaps = scorecard["suites"]["dev_B"]["vocabulary_alias_gaps"]
    if all_misses:
        lines.append("")
        lines.append("## Misses & False Positives")
        for m in all_misses:
            lines.append(f"- `{m['suite']}` `{m['fixture_id']}` ({m['kind']}): {json.dumps(m)}")
    if rw_mr["alerts"]:
        lines.append("")
        lines.append("## Real-World Module False Positives")
        for al in rw_mr["alerts"][:10]:
            lines.append(f"- `{al['path']}` -> `{al['verdict']}` ({al['indicators']})")
    if dev_b_alias_gaps:
        lines.append("")
        lines.append("## Exact Indicator Alias Discrepancies (Structurally Detected, Alias String Differs)")
        for g in dev_b_alias_gaps:
            lines.append(
                f"- `{g['fixture_id']}`: exact missing `{g['exact_missing']}` "
                f"(semantic missing `{g['semantic_missing']}`)"
            )

    return "\n".join(lines) + "\n"


# =============================================================================
# Main Orchestrator
# =============================================================================

def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Cycle 4 Pillar C Quantitative Verification Harness"
    )
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR)
    ap.add_argument("--scorecard-out", type=Path, default=DEFAULT_SCORECARD)
    ap.add_argument("--dev-seed", type=int, default=DEV_SEED)
    ap.add_argument("--blind-seed", type=int, default=BLIND_SEED)
    ap.add_argument("--real-modules", type=int, default=100)
    ap.add_argument("--determinism-runs", type=int, default=3)
    ap.add_argument("--keep-workdir", action="store_true")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    work_dir: Path = args.work_dir
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    try:
        suite_specs = [
            ("dev_A", args.dev_seed, "A"),
            ("dev_B", args.dev_seed, "B"),
            ("blind_B", args.blind_seed, "B"),
        ]
        manifests: Dict[str, Dict[str, Any]] = {}
        suites: Dict[str, Dict[str, Any]] = {}

        for sname, seed, variant in suite_specs:
            sdir = work_dir / sname
            print(f"[arena] Generating {sname} (seed={seed}, variant={variant})...", file=sys.stderr)
            manifest = generate_suite(sdir, seed, variant)
            manifests[sname] = manifest
            print(f"[arena] Evaluating Blue engine on {sname}...", file=sys.stderr)
            suites[sname] = evaluate_suite(sname, sdir, manifest, work_dir)

        print(f"[arena] Verifying {args.determinism_runs}-run determinism on dev_B...", file=sys.stderr)
        determinism = verify_determinism(
            work_dir / "dev_B",
            suites["dev_B"],
            manifests["dev_B"],
            runs=args.determinism_runs,
        )

        print(f"[arena] Running real-world calibration (up to {args.real_modules} modules + /boot probe)...", file=sys.stderr)
        real_world = run_real_world_calibration(work_dir, target_modules=args.real_modules)

        ru_children = resource.getrusage(resource.RUSAGE_CHILDREN)
        rusage_children_mib = round(ru_children.ru_maxrss / 1024.0, 3)
        total_wall = round(time.monotonic() - t0, 3)

        hypotheses = build_hypothesis_summary(suites, determinism, real_world, rusage_children_mib)

        scorecard: Dict[str, Any] = {
            "schema_version": "1.0.0",
            "cycle": 4,
            "pillar": "C_kernel_initramfs_lkm_ebpf",
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "config": {
                "red_generator": str(RED_GEN),
                "blue_engine": str(BLUE_ENGINE),
                "work_dir": str(work_dir),
                "dev_seed": args.dev_seed,
                "blind_seed": args.blind_seed,
                "determinism_runs": args.determinism_runs,
                "real_modules_target": args.real_modules,
            },
            "total_benchmark_wall_seconds": total_wall,
            "hypotheses": hypotheses,
            "real_world_calibration": real_world,
            "suites": suites,
        }

        args.scorecard_out.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(scorecard, indent=2, sort_keys=False, ensure_ascii=True, allow_nan=False) + "\n"
        # Self-validate our own scorecard for strict RFC 8259
        sc_ok, _, sc_issues = validate_rfc8259_json(payload.encode("utf-8"))
        if not sc_ok:
            raise RuntimeError(f"Generated scorecard failed RFC 8259 self-check: {sc_issues}")
        args.scorecard_out.write_text(payload, encoding="utf-8")

        md = format_markdown_summary(scorecard)
        sys.stdout.write(md)
        print(f"[arena] Scorecard saved -> {args.scorecard_out} ({total_wall:.2f}s)", file=sys.stderr)
        return 0
    finally:
        if not args.keep_workdir and work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
