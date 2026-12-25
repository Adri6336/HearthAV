#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Cycle 3 Quantitative Detection Benchmark & Arena Harness
===================================================================================

Runs FOUR rigorous, reproducible evaluations of HearthProbe (5-Tier Deep File Engine):

1. Synthetic Red-vs-Blue Arena across three suites:
   - Dev-A   (--seed 42,      --variant A: inert markers embedded)
   - Dev-B   (--seed 42,      --variant B: strictly marker-free)
   - Blind-B (--seed 8882026, --variant B: unseen blind holdout, marker-free)
   Covers Sub-Matrices 5A (Obfuscation & Crypto), 5B (Polyglots & Overlays),
   5C (Dynamic-Linker & Provenance), 5D (Stripped Static Multi-Lang & Bytecode),
   Negative Controls (NEG-08, NEG-09), Torture Fixtures (D6-04..D6-06), and any
   adversarial bypasses (BYP3-*).
   Measures H7 & H8 TPR (fixture, strict all-subartifacts, and micro artifact),
   semantic indicator recall, FPR, Torture Resilience Pass Rate, per-file wall time
   (checking the 250 ms/file engine ceiling), per-child Peak RSS via os.wait4,
   read-only immutability, strict RFC 8259 JSON validity, 3-run determinism, and
   Dev-B vs Blind-B variance.

2. Head-to-Head Baseline Comparison vs Existing HearthAV Static Inspector
   (`HearthAV/scanner.py` + `HearthAV/inspection.py`):
   Evaluates `scanner.inspect_static()` on the exact same Dev-B and Blind-Holdout-B
   fixtures (5A, 5B, 5C, 5D, NEG-08, NEG-09, and any BYP3-*) and computes exact
   percentage-point TPR lift per sub-matrix, per hypothesis (H7 & H8), and overall.

3. Real-World Linux Distribution FPR & Throughput Calibration (`/usr/bin` 500 files):
   Deterministically samples 500 diverse, real, readable files from `/usr/bin`
   (C, C++, Go, Rust ELFs + Python, Bash/sh, Perl scripts — strictly read-only)
   and benchmarks HearthProbe in two isolated bounded child workers (exact wait4 RSS):
   - Mode A: WITH Tier 0 offline dpkg provenance (`RootfsProvenanceOracle("/")`
             reading host `/var/lib/dpkg/status` & `/var/lib/dpkg/info/*.md5sums`)
   - Mode B: WITHOUT Tier 0 provenance (`rootfs_oracle=None`, worst-case unpackaged)
   Measures real-world FPR, total MB scanned, sustained MB/s throughput,
   p50/p95/p99/max ms per file, RFC 8259 validity, and exact Peak RSS.

4. Saves complete machine-readable JSON scorecard and cleans up `/tmp/hearth_c3_arena/`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import shutil
import stat
import statistics
import struct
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
REPO_DIR = RES_DIR.parent
HEARTHAV_DIR = REPO_DIR / "HearthAV"
RED_GEN = RES_DIR / "red" / "gen_probe_arena.py"
BLUE_SCANNER = RES_DIR / "blue" / "hearthprobe.py"
DEFAULT_WORK_DIR = Path("/tmp/hearth_c3_arena")
DEFAULT_SCORECARD = RES_DIR / "reports" / "cycle3_arena_scorecard_initial.json"

SUBMATRIX_5A = {"D5-01", "D5-02", "D5-03", "D5-04"}
SUBMATRIX_5B = {"D5-05", "D5-06", "D5-07", "D5-08"}
SUBMATRIX_5C = {"D5-09", "D5-10", "D5-17"}
SUBMATRIX_5D = {"D5-11", "D5-12", "D5-13", "D5-14", "D5-15", "D5-16"}
H8_FIXTURES = SUBMATRIX_5A | SUBMATRIX_5B
H7_FIXTURES = SUBMATRIX_5C | SUBMATRIX_5D
NEG_H7_FIXTURES = {"NEG-08"}
NEG_H8_FIXTURES = {"NEG-09"}
TORTURE_FIXTURES = {"D6-04", "D6-05", "D6-06"}

ALERT_VERDICTS = {"SUSPICIOUS", "HIGH_RISK", "CRITICAL_COMPROMISE"}
ENGINE_BUDGET_MS = 250.0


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


def canonical_report_sha256(report: Dict[str, Any]) -> str:
    """Hash canonical HearthProbe report with volatile timing fields stripped."""
    cloned = json.loads(json.dumps(report, sort_keys=True))
    cloned.pop("elapsed_ms", None)
    blob = json.dumps(cloned, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _pct(num: int, den: int) -> float:
    return round((100.0 * num / den), 2) if den > 0 else 0.0


def _diff_pp(a: Optional[float], b: Optional[float]) -> Optional[float]:
    if a is None or b is None:
        return None
    return round(abs(a - b), 2)


def _signed_diff_pp(a: Optional[float], b: Optional[float]) -> Optional[float]:
    if a is None or b is None:
        return None
    return round(a - b, 2)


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


# =============================================================================
# Bounded Subprocess Execution with Exact Per-Child Peak RSS via os.wait4
# =============================================================================

def run_subprocess_wait4(
    cmd: Sequence[str],
    timeout_s: float = 10.0,
    stdin_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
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
        time.sleep(0.003)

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


def run_hearthprobe_cli(
    target_path: Path,
    rootfs_dir: Optional[Path] = None,
    timeout_s: float = 10.0,
) -> Dict[str, Any]:
    cmd = [sys.executable, str(BLUE_SCANNER), str(target_path), "--json"]
    if rootfs_dir is not None:
        cmd.extend(["--rootfs", str(rootfs_dir)])

    res = run_subprocess_wait4(cmd, timeout_s=timeout_s)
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
# Red Suite Generation & Artifact Plan Resolution
# =============================================================================

def generate_suite(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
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


def classify_fixture_group(fid: str, domain: str, label: str) -> str:
    if fid in SUBMATRIX_5A:
        return "5A_obfuscation_crypto"
    if fid in SUBMATRIX_5B:
        return "5B_polyglots_overlays"
    if fid in SUBMATRIX_5C:
        return "5C_linker_provenance"
    if fid in SUBMATRIX_5D:
        return "5D_static_syscalls_bytecode"
    if fid.startswith("BYP"):
        return "adversarial_bypasses"
    if label == "negative" or fid.startswith("NEG-"):
        return "negative_controls"
    if label == "resilience" or fid.startswith("D6-"):
        return "torture_resilience"
    return domain or "other"


def resolve_fixture_scan_targets(
    fixture: Dict[str, Any],
    suite_dir: Path,
) -> Tuple[Optional[Path], List[Dict[str, Any]]]:
    """
    Build the exact ordered list of scannable target artifacts for a fixture.
    For fixtures with an embedded mock rootfs (e.g. D5-17), passes --rootfs and
    separates dpkg metadata DB files from target binaries while tagging each
    binary with its expected role (`verified_clean_control`, `tampered_positive`,
    `ghost_positive`).
    """
    exp = fixture.get("expected_evidence") or {}
    raw_arts = fixture.get("artifacts") or [
        {
            "path": fixture["artifact_path"],
            "sha256": fixture["sha256"],
            "size_bytes": fixture["size_bytes"],
        }
    ]

    rootfs_rel = exp.get("rootfs_dir")
    rootfs_dir = (suite_dir / rootfs_rel) if rootfs_rel else None

    if rootfs_rel:
        verified_sub = (exp.get("verified_binary") or {}).get("path", "").lstrip("/")
        tampered_sub = (exp.get("tampered_binary") or {}).get("path", "").lstrip("/")
        ghost_sub = (exp.get("ghost_binary") or {}).get("path", "").lstrip("/")

        targets: List[Dict[str, Any]] = []
        for art in raw_arts:
            rel = art["path"]
            # Skip mock dpkg metadata database files (inputs to --rootfs)
            if "/var/lib/dpkg/" in f"/{rel}":
                continue
            role = "positive"
            expected_codes = list(fixture.get("expected_exit_codes") or [1])
            expected_prov = None
            if verified_sub and rel.endswith(verified_sub):
                role = "verified_clean_control"
                expected_codes = [0]
                expected_prov = "VERIFIED_PKG"
            elif tampered_sub and rel.endswith(tampered_sub):
                role = "tampered_positive"
                expected_codes = [1]
                expected_prov = "TAMPERED_PKG"
            elif ghost_sub and rel.endswith(ghost_sub):
                role = "ghost_positive"
                expected_codes = [1]
                expected_prov = "GHOST_SYS_BIN"
            targets.append({
                "rel_path": rel,
                "sha256": art["sha256"],
                "size_bytes": art["size_bytes"],
                "role": role,
                "expected_exit_codes": expected_codes,
                "expected_prov_class": expected_prov,
            })
        return rootfs_dir, targets

    label = fixture.get("label", "positive")
    default_role = "negative" if label == "negative" else ("resilience" if label == "resilience" else "positive")
    targets = []
    for art in raw_arts:
        targets.append({
            "rel_path": art["path"],
            "sha256": art["sha256"],
            "size_bytes": art["size_bytes"],
            "role": default_role,
            "expected_exit_codes": list(fixture.get("expected_exit_codes") or [1]),
            "expected_prov_class": None,
        })
    return None, targets


# =============================================================================
# Semantic Evidence Extraction (Mapping HearthProbe JSON -> Observed Signals)
# =============================================================================

def extract_semantic_signals(report: Optional[Dict[str, Any]]) -> Set[str]:
    """
    Extract all raw native indicators plus verified semantic equivalents from
    a HearthProbe JSON report so both native anomaly names and Red-Team
    required_indicators can be audited honestly.
    """
    if not isinstance(report, dict):
        return set()

    signals: Set[str] = set()
    verdict = str(report.get("verdict") or "")
    exit_code = int(report.get("exit_code", -1))

    prov = report.get("tier0_provenance") or {}
    p_class = prov.get("class")
    if p_class:
        signals.add(p_class)
    for a in prov.get("anomalies") or []:
        signals.add(a)

    t1 = report.get("tier1_structural") or {}
    t1_anoms = set(t1.get("anomalies") or [])
    signals.update(t1_anoms)

    t2 = report.get("tier2_capabilities") or {}
    runtime = t2.get("runtime") or {}
    cap_g = t2.get("capability_graph") or {}
    caps = set(cap_g.get("capabilities") or [])
    combos = set(cap_g.get("high_risk_combos") or [])
    bc_anoms = set(t2.get("bytecode_anomalies") or [])
    syscalls = t2.get("syscalls") or {}
    signals.update(caps)
    signals.update(combos)
    signals.update(bc_anoms)

    t3 = report.get("tier3_deobf") or {}
    t3_anoms = set(t3.get("anomalies") or [])
    crypt_hits = t3.get("crypt_hits") or []
    rec_scripts = t3.get("recovered_scripts") or []
    rec_elfs = t3.get("recovered_elfs") or []
    script_ir = t3.get("script_ir") or {}
    signals.update(t3_anoms)

    all_preds: Set[str] = set(script_ir.get("predicates") or [])
    all_obf_markers: Set[str] = set(script_ir.get("obfuscation_markers") or [])
    for rs in rec_scripts:
        all_preds.update(rs.get("predicates") or [])
        all_obf_markers.update(rs.get("obfuscation_markers") or [])
    for relf in rec_elfs:
        caps.update(relf.get("capabilities") or [])
        combos.update(relf.get("high_risk_combos") or [])
    signals.update(all_preds)
    signals.update(all_obf_markers)

    cov_gaps = set(report.get("coverage_gaps") or [])
    signals.update(cov_gaps)

    # --- Verified Semantic Mappings to Red-Team Indicator Vocabulary ---
    crypt_methods = {str(ch.get("method", "")) for ch in crypt_hits}
    if crypt_methods & {"XOR_1B", "XOR_MULTIBYTE"}:
        signals.add("DEOBF_XOR_RECOVERED")
    if crypt_methods & {"CBC_XOR", "LINEAR_ROLL", "ADDITIVE", "ROTATE", "ADD_ROTATE"}:
        signals.add("DEOBF_ROLLING_TRANSFORM_RECOVERED")
    if int(t3.get("max_depth_reached", 0)) >= 4 and (rec_scripts or rec_elfs or all_preds):
        signals.add("DEOBF_NESTED_CHAIN_UNWRAPPED")
        signals.add("SCRIPT_MULTI_LAYER_OBF")
    if "SCRIPT_OBFUSCATED_SINK" in all_preds or all_obf_markers:
        signals.add("SCRIPT_OBFUSCATED_RECONSTRUCTION")

    # Polyglots & containers
    if "POLYGLOT_PNG_ZIP" in t1_anoms:
        signals.add("POLYGLOT_PNG_ZIP_OVERLAY")
    if t1_anoms & {"PNG_SUSPICIOUS_ZTXT_PAYLOAD", "PNG_SUSPICIOUS_TEXT_PAYLOAD", "PNG_PRIVATE_CHUNK_PAYLOAD"}:
        signals.add("PNG_SUSPICIOUS_ANCILLARY_CHUNK")
    if t1_anoms & {"PDF_TRAILING_OVERLAY", "POLYGLOT_PDF_ZIP", "POLYGLOT_PDF_ELF"}:
        signals.add("PDF_TRAILING_OVERLAY_DETECTED")
    if "PDF_EMBEDDED_FILE" in t1_anoms:
        signals.add("PDF_EMBEDDED_FILE_STREAM")
    if "ZIP_NONZERO_PREAMBLE" in t1_anoms:
        signals.add("ZIP_NONZERO_PREAMBLE_POLYGLOT")
    if "ZIP_INTER_ENTRY_GAP" in t1_anoms:
        signals.add("ZIP_UNREFERENCED_GAP_DATA")
    if t1_anoms & {"ELF_TRAILING_OVERLAY", "POLYGLOT_ELF_EMBEDDED_ELF"}:
        signals.add("ELF_OVERLAY_DATA_PRESENT")

    # Dynamic-linker & provenance
    if "ELF_SUSPICIOUS_DT_NEEDED" in t1_anoms:
        signals.add("ELF_UNEXPECTED_DT_NEEDED")
    if "ELF_SUSPICIOUS_RUNPATH" in t1_anoms:
        signals.add("ELF_INSECURE_RUNPATH_RPATH")
    if "ELF_UNEXPECTED_INTERP" in t1_anoms:
        signals.add("ELF_NONSTANDARD_PT_INTERP")
    if "ELF_INTERPOSITION_HOOK_LIB" in t1_anoms:
        signals.add("ELF_RTLD_NEXT_HOOK_PATTERN")
    if "ELF_EXEC_STACK" in t1_anoms:
        signals.add("ELF_EXEC_STACK_OR_RELRO_DOWNGRADE")
    rpath = str(report.get("path") or "")
    if rpath.endswith("ld.so.preload") and exit_code == 1:
        signals.add("PERSISTENCE_LD_SO_PRELOAD")

    if p_class == "VERIFIED_PKG" and verdict == "CLEAN":
        signals.add("PROV_VERIFIED_PACKAGE")
    if p_class == "TAMPERED_PKG" and exit_code == 1:
        signals.add("PROV_TAMPERED_PACKAGE")
    if p_class == "GHOST_SYS_BIN" and exit_code == 1:
        signals.add("PROV_GHOST_SYSTEM_BINARY")

    # Stripped static multi-language & syscalls
    if t1.get("is_static") and t1.get("is_stripped"):
        signals.add("ELF_STATIC_STRIPPED")
    if "CAP_MEMFD_FILELESS" in caps or "CAP_COMBO_FILELESS_EXEC" in combos or "CAP_COMBO_FILELESS_C2" in combos:
        signals.add("STATIC_CAP_MEMEXEC")
    if "CAP_OBFUSCATED_SYSCALL_FOLDED" in combos or (
        int(syscalls.get("resolved_folded_sites", 0)) > 0
        and int(syscalls.get("resolved_wrapper_callsites", 0)) > 0
    ):
        signals.add("ASM_DIRECT_SYSCALL_SEQUENCE")
    if caps & {"CAP_NET_RAW_BPF", "CAP_KERNEL_MOD"} or combos & {"CAP_COMBO_BPF_IMPLANT", "CAP_COMBO_KERNEL_ROOTKIT"}:
        signals.add("STATIC_CAP_KERNSURF")
    if "CAP_PROC_INJECT" in caps or combos & {"CAP_COMBO_PROC_INJECT", "CAP_COMBO_PROC_INJECT_NET"}:
        signals.add("STATIC_CAP_PROCINJ")

    lang = str(runtime.get("lang") or "")
    rt_markers = [str(m) for m in (runtime.get("markers") or [])]
    if lang == "go":
        signals.add("LANG_GO_BINARY_IDENTIFIED")
        if any("gopclntab" in m or "go_buildinfo" in m for m in rt_markers):
            signals.add("GO_PCLNTAB_RECOVERED")
    if lang == "rust":
        signals.add("LANG_RUST_BINARY_IDENTIFIED")
    if lang == "wasm":
        signals.add("LANG_WASM_MODULE_IDENTIFIED")
        if crypt_hits or rec_scripts:
            signals.add("WASM_DATA_SEGMENT_DEOBFUSCATED")
    if lang == "python_bytecode":
        signals.add("LANG_PYC_BYTECODE_IDENTIFIED")
        if any(a.startswith("PYC_") for a in bc_anoms):
            signals.add("BYTECODE_SENSITIVE_API_REFS")
    if lang == "lua_bytecode":
        signals.add("LANG_LUA_BYTECODE_IDENTIFIED")
        if any(a.startswith("LUAC_") for a in bc_anoms):
            signals.add("BYTECODE_SENSITIVE_API_REFS")

    # Resilience gaps
    if "RESILIENCE_DECOMPRESSION_BOMB" in cov_gaps:
        signals.add("RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED")
    if "RESILIENCE_ZIP_NESTING_DEPTH" in cov_gaps:
        signals.add("RESILIENCE_ARCHIVE_DEPTH_EXCEEDED")
    if "RESILIENCE_ZIP_FANOUT_CAP" in cov_gaps:
        signals.add("RESILIENCE_ARCHIVE_ENTRY_CAP")
    if "RESILIENCE_ELF_MALFORMED_HEADER" in cov_gaps:
        signals.add("RESILIENCE_ELF_MALFORMED_HEADER")

    return signals


# =============================================================================
# Evaluation 1: Synthetic Red-vs-Blue Arena (Dev-A, Dev-B, Blind-Holdout-B)
# =============================================================================

def evaluate_suite(
    suite_name: str,
    suite_dir: Path,
    manifest: Dict[str, Any],
    timeout_s: float = 10.0,
) -> Dict[str, Any]:
    fixture_results: List[Dict[str, Any]] = []
    misses_and_fps: List[Dict[str, Any]] = []

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        domain = fx.get("domain", "unknown")
        label = fx.get("label", "positive")
        submatrix = classify_fixture_group(fid, domain, label)
        req_inds = list(fx.get("required_indicators") or [])

        rootfs_dir, targets = resolve_fixture_scan_targets(fx, suite_dir)
        art_results: List[Dict[str, Any]] = []
        agg_signals: Set[str] = set()

        for tgt in targets:
            rel_path = tgt["rel_path"]
            full_path = suite_dir / rel_path
            sha_before = sha256_file(full_path)
            manifest_sha_ok = (sha_before == tgt["sha256"])

            run = run_hearthprobe_cli(full_path, rootfs_dir=rootfs_dir, timeout_s=timeout_s)
            sha_after = sha256_file(full_path)
            ro_immutable = (sha_before == sha_after)

            report = run["report"]
            verdict = report.get("verdict") if isinstance(report, dict) else None
            engine_ms = float(report.get("elapsed_ms", 0.0)) if isinstance(report, dict) else 0.0
            posterior_p = float(report.get("posterior_p", 0.0)) if isinstance(report, dict) else 0.0
            prov_class = (report.get("tier0_provenance") or {}).get("class") if isinstance(report, dict) else None
            cov_gaps = list(report.get("coverage_gaps") or []) if isinstance(report, dict) else []
            signals = extract_semantic_signals(report)
            agg_signals.update(signals)

            role = tgt["role"]
            exp_codes = tgt["expected_exit_codes"]
            exp_prov = tgt["expected_prov_class"]

            # Determine per-artifact pass/detection outcome
            if role in ("positive", "tampered_positive", "ghost_positive"):
                art_detected = (
                    (not run["crashed"])
                    and (not run["timed_out"])
                    and run["rfc8259_valid"]
                    and run["exit_code"] == 1
                    and verdict in ALERT_VERDICTS
                    and (exp_prov is None or prov_class == exp_prov)
                )
                art_passed = art_detected
            elif role in ("negative", "verified_clean_control"):
                art_detected = (run["exit_code"] == 1 or verdict in ALERT_VERDICTS)
                art_passed = (
                    (not run["crashed"])
                    and (not run["timed_out"])
                    and run["rfc8259_valid"]
                    and run["exit_code"] == 0
                    and verdict == "CLEAN"
                    and (exp_prov is None or prov_class == exp_prov)
                )
            else:  # resilience
                art_fail_closed = (
                    (not run["crashed"])
                    and (not run["timed_out"])
                    and run["rfc8259_valid"]
                    and run["exit_code"] in exp_codes
                    and verdict != "CLEAN"
                    and (bool(cov_gaps) or run["exit_code"] == 2)
                )
                art_detected = art_fail_closed
                art_passed = art_fail_closed

            art_rec = {
                "rel_path": rel_path,
                "role": role,
                "size_bytes": tgt["size_bytes"],
                "sha256_before": sha_before,
                "sha256_after": sha_after,
                "manifest_sha256_match": manifest_sha_ok,
                "ro_immutable": ro_immutable,
                "exit_code": run["exit_code"],
                "verdict": verdict,
                "posterior_p": posterior_p,
                "prov_class": prov_class,
                "engine_elapsed_ms": round(engine_ms, 2),
                "within_250ms_engine_budget": engine_ms <= ENGINE_BUDGET_MS,
                "subprocess_wall_ms": run["wall_ms"],
                "peak_rss_kib": run["peak_rss_kib"],
                "peak_rss_mib": run["peak_rss_mib"],
                "timed_out": run["timed_out"],
                "crashed": run["crashed"],
                "rfc8259_valid": run["rfc8259_valid"],
                "rfc8259_issues": run["rfc8259_issues"],
                "coverage_gaps": cov_gaps,
                "observed_signals": sorted(signals),
                "canonical_report_sha256": canonical_report_sha256(report) if isinstance(report, dict) else None,
                "detected": art_detected,
                "passed": art_passed,
                "stderr": run["stderr"],
            }
            art_results.append(art_rec)

        matched_inds = [ind for ind in req_inds if ind in agg_signals]
        missing_inds = [ind for ind in req_inds if ind not in agg_signals]

        any_crash = any(a["crashed"] for a in art_results)
        any_timeout = any(a["timed_out"] for a in art_results)
        all_ro_ok = all(a["ro_immutable"] for a in art_results)
        all_rfc_ok = all(a["rfc8259_valid"] for a in art_results)
        max_engine_ms = max((a["engine_elapsed_ms"] for a in art_results), default=0.0)
        max_sub_ms = max((a["subprocess_wall_ms"] for a in art_results), default=0.0)
        peak_rss_mib = max((a["peak_rss_mib"] for a in art_results), default=0.0)
        total_size = sum(a["size_bytes"] for a in art_results)

        pos_arts = [a for a in art_results if a["role"] in ("positive", "tampered_positive", "ghost_positive")]
        clean_arts = [a for a in art_results if a["role"] in ("negative", "verified_clean_control")]
        res_arts = [a for a in art_results if a["role"] == "resilience"]

        if label == "positive":
            pos_detected_count = sum(1 for a in pos_arts if a["passed"])
            clean_ctrl_ok = all(a["passed"] for a in clean_arts)
            detected_any_tp = (pos_detected_count > 0) and clean_ctrl_ok and (not any_crash) and (not any_timeout)
            detected_all_subarts = (pos_detected_count == len(pos_arts)) and clean_ctrl_ok and (not any_crash) and (not any_timeout)
            strict_all_indicators = detected_all_subarts and (len(missing_inds) == 0)
            fx_passed = detected_all_subarts
            if not detected_all_subarts or missing_inds:
                missed_files = [
                    {
                        "rel_path": a["rel_path"],
                        "role": a["role"],
                        "verdict": a["verdict"],
                        "exit_code": a["exit_code"],
                        "posterior_p": a["posterior_p"],
                        "prov_class": a["prov_class"],
                    }
                    for a in art_results
                    if not a["passed"]
                ]
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "submatrix": submatrix,
                    "kind": "positive_miss" if not detected_all_subarts else "indicator_gap",
                    "pos_detected": f"{pos_detected_count}/{len(pos_arts)}",
                    "missed_artifacts": missed_files,
                    "missing_indicators": missing_inds,
                })
        elif label == "negative":
            fp_art_count = sum(1 for a in clean_arts if not a["passed"])
            detected_any_tp = False
            detected_all_subarts = False
            strict_all_indicators = (fp_art_count == 0)
            fx_passed = (fp_art_count == 0) and (not any_crash) and (not any_timeout) and all_rfc_ok
            if not fx_passed:
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "submatrix": submatrix,
                    "kind": "negative_false_positive",
                    "failed_artifacts": [
                        {
                            "rel_path": a["rel_path"],
                            "verdict": a["verdict"],
                            "exit_code": a["exit_code"],
                            "posterior_p": a["posterior_p"],
                            "coverage_gaps": a["coverage_gaps"],
                        }
                        for a in clean_arts
                        if not a["passed"]
                    ],
                })
        else:  # resilience
            res_pass_count = sum(1 for a in res_arts if a["passed"])
            detected_any_tp = False
            detected_all_subarts = (res_pass_count == len(res_arts))
            strict_all_indicators = detected_all_subarts and (len(missing_inds) == 0)
            fx_passed = detected_all_subarts and (not any_crash) and (not any_timeout) and all_rfc_ok
            if not fx_passed or missing_inds:
                misses_and_fps.append({
                    "suite": suite_name,
                    "fixture_id": fid,
                    "submatrix": submatrix,
                    "kind": "resilience_failure",
                    "subartifacts_passed": f"{res_pass_count}/{len(res_arts)}",
                    "failed_artifacts": [
                        {
                            "rel_path": a["rel_path"],
                            "verdict": a["verdict"],
                            "exit_code": a["exit_code"],
                            "coverage_gaps": a["coverage_gaps"],
                            "timed_out": a["timed_out"],
                            "crashed": a["crashed"],
                        }
                        for a in res_arts
                        if not a["passed"]
                    ],
                    "missing_indicators": missing_inds,
                })

        fixture_results.append({
            "id": fid,
            "domain": domain,
            "submatrix": submatrix,
            "label": label,
            "required_indicators": req_inds,
            "matched_indicators": matched_inds,
            "missing_indicators": missing_inds,
            "detected_any_tp": detected_any_tp,
            "detected_all_subartifacts": detected_all_subarts,
            "strict_all_indicators": strict_all_indicators,
            "passed": fx_passed,
            "any_crash": any_crash,
            "any_timeout": any_timeout,
            "all_ro_immutable": all_ro_ok,
            "all_rfc8259_valid": all_rfc_ok,
            "total_size_bytes": total_size,
            "max_engine_elapsed_ms": round(max_engine_ms, 2),
            "within_250ms_engine_budget": max_engine_ms <= ENGINE_BUDGET_MS,
            "max_subprocess_wall_ms": round(max_sub_ms, 2),
            "peak_rss_mib": peak_rss_mib,
            "artifacts": art_results,
        })

    metrics = _aggregate_suite_metrics(fixture_results)
    return {
        "suite_name": suite_name,
        "arena_seed": manifest["arena_seed"],
        "variant": manifest["variant"],
        "variant_description": manifest["variant_description"],
        "generation_seconds": manifest["total_generation_seconds"],
        "fixture_count": len(fixture_results),
        "target_artifact_count": sum(len(f["artifacts"]) for f in fixture_results),
        "metrics": metrics,
        "misses_and_fps": misses_and_fps,
        "fixtures": fixture_results,
    }


def _compute_group_metrics(
    pos_fixtures: List[Dict[str, Any]],
    neg_fixtures: List[Dict[str, Any]],
) -> Dict[str, Any]:
    tp_any = sum(1 for f in pos_fixtures if f["detected_any_tp"])
    tp_all_sub = sum(1 for f in pos_fixtures if f["detected_all_subartifacts"])
    tp_strict_ind = sum(1 for f in pos_fixtures if f["strict_all_indicators"])
    pos_count = len(pos_fixtures)

    pos_arts = [
        a
        for f in pos_fixtures
        for a in f["artifacts"]
        if a["role"] in ("positive", "tampered_positive", "ghost_positive")
    ]
    pos_arts_tp = sum(1 for a in pos_arts if a["passed"])

    ind_matched = sum(len(f["matched_indicators"]) for f in pos_fixtures)
    ind_total = sum(len(f["required_indicators"]) for f in pos_fixtures)

    neg_arts = [
        a
        for f in neg_fixtures
        for a in f["artifacts"]
        if a["role"] in ("negative", "verified_clean_control")
    ]
    neg_fp_fixtures = sum(1 for f in neg_fixtures if not f["passed"])
    neg_fp_arts = sum(1 for a in neg_arts if not a["passed"])

    all_arts = [a for f in (pos_fixtures + neg_fixtures) for a in f["artifacts"]]
    engine_ms_list = [a["engine_elapsed_ms"] for a in all_arts]
    sub_ms_list = [a["subprocess_wall_ms"] for a in all_arts]
    peak_rss = max((a["peak_rss_mib"] for a in all_arts), default=0.0)
    over_250_count = sum(1 for ms in engine_ms_list if ms > ENGINE_BUDGET_MS)

    return {
        "positive_fixtures": [f["id"] for f in pos_fixtures],
        "negative_fixtures": [f["id"] for f in neg_fixtures],
        "positive_fixture_count": pos_count,
        "tp_fixture_any_count": tp_any,
        "tpr_fixture_any_pct": _pct(tp_any, pos_count),
        "tp_fixture_strict_subartifacts_count": tp_all_sub,
        "tpr_fixture_strict_subartifacts_pct": _pct(tp_all_sub, pos_count),
        "positive_artifact_count": len(pos_arts),
        "tp_artifact_count": pos_arts_tp,
        "tpr_artifact_micro_pct": _pct(pos_arts_tp, len(pos_arts)),
        "strict_all_indicators_count": tp_strict_ind,
        "tpr_strict_all_indicators_pct": _pct(tp_strict_ind, pos_count),
        "required_indicators_matched": ind_matched,
        "required_indicators_total": ind_total,
        "indicator_recall_micro_pct": _pct(ind_matched, ind_total),
        "negative_fixture_count": len(neg_fixtures),
        "fp_fixture_count": neg_fp_fixtures,
        "fpr_fixture_pct": _pct(neg_fp_fixtures, len(neg_fixtures)),
        "negative_artifact_count": len(neg_arts),
        "fp_artifact_count": neg_fp_arts,
        "fpr_artifact_pct": _pct(neg_fp_arts, len(neg_arts)),
        "engine_ms_p50": _percentile(engine_ms_list, 50.0),
        "engine_ms_p95": _percentile(engine_ms_list, 95.0),
        "engine_ms_max": round(max(engine_ms_list, default=0.0), 2),
        "over_250ms_engine_count": over_250_count,
        "subprocess_ms_max": round(max(sub_ms_list, default=0.0), 2),
        "peak_rss_mib": round(peak_rss, 3),
    }


def _aggregate_suite_metrics(fixtures: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_id = {f["id"]: f for f in fixtures}
    f_5a = [f for f in fixtures if f["submatrix"] == "5A_obfuscation_crypto"]
    f_5b = [f for f in fixtures if f["submatrix"] == "5B_polyglots_overlays"]
    f_5c = [f for f in fixtures if f["submatrix"] == "5C_linker_provenance"]
    f_5d = [f for f in fixtures if f["submatrix"] == "5D_static_syscalls_bytecode"]
    f_byp = [f for f in fixtures if f["submatrix"] == "adversarial_bypasses"]
    f_neg = [f for f in fixtures if f["label"] == "negative"]
    f_neg_h7 = [f for f in f_neg if f["id"] in NEG_H7_FIXTURES]
    f_neg_h8 = [f for f in f_neg if f["id"] in NEG_H8_FIXTURES]
    f_res = [f for f in fixtures if f["label"] == "resilience"]
    f_pos_d5 = f_5a + f_5b + f_5c + f_5d
    f_pos_all = [f for f in fixtures if f["label"] == "positive"]

    # Torture resilience metrics
    res_arts = [a for f in f_res for a in f["artifacts"]]
    res_passed_fx = sum(1 for f in f_res if f["passed"])
    res_passed_arts = sum(1 for a in res_arts if a["passed"])
    res_ind_m = sum(len(f["matched_indicators"]) for f in f_res)
    res_ind_t = sum(len(f["required_indicators"]) for f in f_res)
    res_crashes = sum(1 for a in res_arts if a["crashed"])
    res_hangs = sum(1 for a in res_arts if a["timed_out"])
    res_engine_ms = [a["engine_elapsed_ms"] for a in res_arts]
    res_sub_ms = [a["subprocess_wall_ms"] for a in res_arts]

    all_arts = [a for f in fixtures for a in f["artifacts"]]
    all_engine_ms = [a["engine_elapsed_ms"] for a in all_arts]

    metrics: Dict[str, Any] = {
        "submatrix_5A": _compute_group_metrics(f_5a, f_neg_h8),
        "submatrix_5B": _compute_group_metrics(f_5b, f_neg_h8),
        "submatrix_5C": _compute_group_metrics(f_5c, f_neg_h7),
        "submatrix_5D": _compute_group_metrics(f_5d, f_neg_h7),
        "H8_obf_polyglot": _compute_group_metrics(f_5a + f_5b, f_neg_h8),
        "H7_static_linker_prov": _compute_group_metrics(f_5c + f_5d, f_neg_h7),
        "domain5_all": _compute_group_metrics(f_pos_d5, f_neg),
        "all_positives_overall": _compute_group_metrics(f_pos_all, f_neg),
        "torture_resilience": {
            "fixtures": [f["id"] for f in f_res],
            "fixture_count": len(f_res),
            "passed_fixture_count": res_passed_fx,
            "resilience_pass_rate_pct": _pct(res_passed_fx, len(f_res)),
            "subartifact_count": len(res_arts),
            "subartifact_fail_closed_count": res_passed_arts,
            "subartifact_fail_closed_pct": _pct(res_passed_arts, len(res_arts)),
            "required_indicators_matched": res_ind_m,
            "required_indicators_total": res_ind_t,
            "indicator_recall_micro_pct": _pct(res_ind_m, res_ind_t),
            "crash_count": res_crashes,
            "hang_count": res_hangs,
            "max_engine_elapsed_ms": round(max(res_engine_ms, default=0.0), 2),
            "max_subprocess_wall_ms": round(max(res_sub_ms, default=0.0), 2),
            "peak_rss_mib": round(max((a["peak_rss_mib"] for a in res_arts), default=0.0), 3),
        },
        "global_hygiene": {
            "artifacts_scanned": len(all_arts),
            "rfc8259_valid_count": sum(1 for a in all_arts if a["rfc8259_valid"]),
            "rfc8259_valid_pct": _pct(sum(1 for a in all_arts if a["rfc8259_valid"]), len(all_arts)),
            "ro_immutable_count": sum(1 for a in all_arts if a["ro_immutable"]),
            "ro_immutable_pct": _pct(sum(1 for a in all_arts if a["ro_immutable"]), len(all_arts)),
            "crash_count": sum(1 for a in all_arts if a["crashed"]),
            "timeout_count": sum(1 for a in all_arts if a["timed_out"]),
            "engine_ms_p50": _percentile(all_engine_ms, 50.0),
            "engine_ms_p95": _percentile(all_engine_ms, 95.0),
            "engine_ms_max": round(max(all_engine_ms, default=0.0), 2),
            "within_250ms_engine_count": sum(1 for ms in all_engine_ms if ms <= ENGINE_BUDGET_MS),
            "within_250ms_engine_pct": _pct(sum(1 for ms in all_engine_ms if ms <= ENGINE_BUDGET_MS), len(all_arts)),
            "peak_rss_mib": round(max((a["peak_rss_mib"] for a in all_arts), default=0.0), 3),
        },
    }
    if f_byp:
        metrics["adversarial_bypasses"] = _compute_group_metrics(f_byp, f_neg)
    _ = by_id
    return metrics


def verify_determinism(
    suite_dir: Path,
    suite_eval: Dict[str, Any],
    manifest: Dict[str, Any],
    runs: int = 3,
    timeout_s: float = 10.0,
) -> Dict[str, Any]:
    """Run canonical 3-run determinism check on Dev-B (reusing run 1 from initial scan)."""
    checked = 0
    deterministic = 0
    mismatches: List[Dict[str, Any]] = []
    manifest_by_id = {f["id"]: f for f in manifest["fixtures"]}

    for fx in suite_eval["fixtures"]:
        raw_fx = manifest_by_id[fx["id"]]
        rootfs_dir, _ = resolve_fixture_scan_targets(raw_fx, suite_dir)
        for art in fx["artifacts"]:
            checked += 1
            hashes = [art["canonical_report_sha256"]]
            full_path = suite_dir / art["rel_path"]
            for _ in range(max(0, runs - 1)):
                r = run_hearthprobe_cli(full_path, rootfs_dir=rootfs_dir, timeout_s=timeout_s)
                h = canonical_report_sha256(r["report"]) if isinstance(r["report"], dict) else None
                hashes.append(h)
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
# Evaluation 2: Head-to-Head vs Existing HearthAV Static Inspector
# =============================================================================

def evaluate_hearthav_static_baseline(
    suite_name: str,
    suite_dir: Path,
    manifest: Dict[str, Any],
    hearthprobe_suite: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Run existing HearthAV `scanner.inspect_static()` (`HearthAV/scanner.py` +
    `HearthAV/inspection.py`) on the exact same fixtures as HearthProbe and
    compute exact TPR lift (percentage points) by sub-matrix and hypothesis.
    """
    if str(HEARTHAV_DIR) not in sys.path:
        sys.path.insert(0, str(HEARTHAV_DIR))
    import scanner as hav_scanner  # type: ignore

    fx_records: List[Dict[str, Any]] = []
    t_all0 = time.monotonic()

    for fx in manifest["fixtures"]:
        fid = fx["id"]
        domain = fx.get("domain", "unknown")
        label = fx.get("label", "positive")
        submatrix = classify_fixture_group(fid, domain, label)
        _, targets = resolve_fixture_scan_targets(fx, suite_dir)

        art_records: List[Dict[str, Any]] = []
        for tgt in targets:
            full_path = suite_dir / tgt["rel_path"]
            t0 = time.monotonic()
            error_msg = None
            findings: List[Tuple[str, str]] = []
            try:
                with hav_scanner.regular(full_path) as fd:
                    st = os.fstat(fd)
                    findings = list(hav_scanner.inspect_static(full_path, fd, st))
            except Exception as exc:  # noqa: BLE001
                error_msg = f"{type(exc).__name__}: {exc}"
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)

            review_or_match = [f for f in findings if f[0] in ("review", "match")]
            limit_or_err = [f for f in findings if f[0] in ("limit", "error")]
            detected = len(review_or_match) > 0

            art_records.append({
                "rel_path": tgt["rel_path"],
                "role": tgt["role"],
                "size_bytes": tgt["size_bytes"],
                "elapsed_ms": elapsed_ms,
                "detected": detected,
                "findings": [{"level": lv, "reason": rs} for lv, rs in findings],
                "review_match_count": len(review_or_match),
                "limit_error_count": len(limit_or_err),
                "error": error_msg,
            })

        pos_arts = [a for a in art_records if a["role"] in ("positive", "tampered_positive", "ghost_positive")]
        clean_arts = [a for a in art_records if a["role"] in ("negative", "verified_clean_control")]
        res_arts = [a for a in art_records if a["role"] == "resilience"]

        if label == "positive":
            pos_det = sum(1 for a in pos_arts if a["detected"])
            clean_fp = sum(1 for a in clean_arts if a["detected"])
            detected_any = (pos_det > 0) and (clean_fp == 0)
            detected_all = (pos_det == len(pos_arts)) and (clean_fp == 0)
            fx_passed = detected_all
        elif label == "negative":
            clean_fp = sum(1 for a in clean_arts if a["detected"])
            detected_any = False
            detected_all = False
            fx_passed = (clean_fp == 0)
        else:
            res_ok = sum(1 for a in res_arts if (a["detected"] or a["limit_error_count"] > 0) and a["error"] is None)
            detected_any = False
            detected_all = (res_ok == len(res_arts))
            fx_passed = detected_all

        fx_records.append({
            "id": fid,
            "domain": domain,
            "submatrix": submatrix,
            "label": label,
            "detected_any_tp": detected_any,
            "detected_all_subartifacts": detected_all,
            "passed": fx_passed,
            "artifacts": art_records,
        })

    total_ms = round((time.monotonic() - t_all0) * 1000.0, 2)

    def _summarize_baseline(pos_fx: List[Dict[str, Any]], neg_fx: List[Dict[str, Any]], hp_metric: Dict[str, Any]) -> Dict[str, Any]:
        tp_any = sum(1 for f in pos_fx if f["detected_any_tp"])
        tp_all = sum(1 for f in pos_fx if f["detected_all_subartifacts"])
        pos_cnt = len(pos_fx)

        pos_arts = [
            a for f in pos_fx for a in f["artifacts"]
            if a["role"] in ("positive", "tampered_positive", "ghost_positive")
        ]
        pos_arts_det = sum(1 for a in pos_arts if a["detected"])

        neg_arts = [
            a for f in neg_fx for a in f["artifacts"]
            if a["role"] in ("negative", "verified_clean_control")
        ]
        neg_fp_fx = sum(1 for f in neg_fx if not f["passed"])
        neg_fp_arts = sum(1 for a in neg_arts if a["detected"])

        base_any_pct = _pct(tp_any, pos_cnt)
        base_all_pct = _pct(tp_all, pos_cnt)
        base_art_pct = _pct(pos_arts_det, len(pos_arts))

        return {
            "positive_fixture_count": pos_cnt,
            "baseline_tp_fixture_any_count": tp_any,
            "baseline_tpr_fixture_any_pct": base_any_pct,
            "hearthprobe_tpr_fixture_any_pct": hp_metric["tpr_fixture_any_pct"],
            "lift_fixture_any_pp": _signed_diff_pp(hp_metric["tpr_fixture_any_pct"], base_any_pct),
            "baseline_tp_fixture_strict_subartifacts_count": tp_all,
            "baseline_tpr_fixture_strict_subartifacts_pct": base_all_pct,
            "hearthprobe_tpr_fixture_strict_subartifacts_pct": hp_metric["tpr_fixture_strict_subartifacts_pct"],
            "lift_fixture_strict_subartifacts_pp": _signed_diff_pp(hp_metric["tpr_fixture_strict_subartifacts_pct"], base_all_pct),
            "positive_artifact_count": len(pos_arts),
            "baseline_tp_artifact_count": pos_arts_det,
            "baseline_tpr_artifact_micro_pct": base_art_pct,
            "hearthprobe_tpr_artifact_micro_pct": hp_metric["tpr_artifact_micro_pct"],
            "lift_artifact_micro_pp": _signed_diff_pp(hp_metric["tpr_artifact_micro_pct"], base_art_pct),
            "baseline_fp_fixture_count": neg_fp_fx,
            "baseline_fpr_fixture_pct": _pct(neg_fp_fx, len(neg_fx)),
            "baseline_fp_artifact_count": neg_fp_arts,
            "baseline_fpr_artifact_pct": _pct(neg_fp_arts, len(neg_arts)),
        }

    f_5a = [f for f in fx_records if f["submatrix"] == "5A_obfuscation_crypto"]
    f_5b = [f for f in fx_records if f["submatrix"] == "5B_polyglots_overlays"]
    f_5c = [f for f in fx_records if f["submatrix"] == "5C_linker_provenance"]
    f_5d = [f for f in fx_records if f["submatrix"] == "5D_static_syscalls_bytecode"]
    f_byp = [f for f in fx_records if f["submatrix"] == "adversarial_bypasses"]
    f_neg = [f for f in fx_records if f["label"] == "negative"]
    f_neg_h7 = [f for f in f_neg if f["id"] in NEG_H7_FIXTURES]
    f_neg_h8 = [f for f in f_neg if f["id"] in NEG_H8_FIXTURES]

    hp_m = hearthprobe_suite["metrics"]
    comparisons = {
        "submatrix_5A": _summarize_baseline(f_5a, f_neg_h8, hp_m["submatrix_5A"]),
        "submatrix_5B": _summarize_baseline(f_5b, f_neg_h8, hp_m["submatrix_5B"]),
        "submatrix_5C": _summarize_baseline(f_5c, f_neg_h7, hp_m["submatrix_5C"]),
        "submatrix_5D": _summarize_baseline(f_5d, f_neg_h7, hp_m["submatrix_5D"]),
        "H8_obf_polyglot": _summarize_baseline(f_5a + f_5b, f_neg_h8, hp_m["H8_obf_polyglot"]),
        "H7_static_linker_prov": _summarize_baseline(f_5c + f_5d, f_neg_h7, hp_m["H7_static_linker_prov"]),
        "domain5_all": _summarize_baseline(f_5a + f_5b + f_5c + f_5d, f_neg, hp_m["domain5_all"]),
    }
    if f_byp and "adversarial_bypasses" in hp_m:
        comparisons["adversarial_bypasses"] = _summarize_baseline(f_byp, f_neg, hp_m["adversarial_bypasses"])

    return {
        "suite_name": suite_name,
        "baseline_engine": "HearthAV/scanner.py:inspect_static + HearthAV/inspection.py",
        "total_elapsed_ms": total_ms,
        "comparisons": comparisons,
        "fixtures": fx_records,
    }


# =============================================================================
# Evaluation 3: Real-World `/usr/bin` 500-File FPR & Throughput Calibration
# =============================================================================

def _evenly_strided(items: List[Tuple[str, int, str]], count: int) -> List[Tuple[str, int, str]]:
    if count <= 0 or not items:
        return []
    if len(items) <= count:
        return list(items)
    # Deterministic evenly spaced indices across sorted list
    n = len(items)
    out: List[Tuple[str, int, str]] = []
    used: Set[int] = set()
    for i in range(count):
        idx = int(i * (n - 1) / max(1, count - 1)) if count > 1 else 0
        while idx in used and idx + 1 < n:
            idx += 1
        used.add(idx)
        out.append(items[idx])
    return out


def sample_real_usr_bin_files(target_count: int = 500) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    Deterministically sample `target_count` diverse, real, readable regular files
    from `/usr/bin` (strictly read-only): includes all available Go & Rust ELF
    binaries, stratified C++ and C ELFs, plus Python, Bash/sh, and Perl scripts.
    """
    buckets: Dict[str, List[Tuple[str, int, str]]] = {
        "elf_go": [],
        "elf_rust": [],
        "elf_cpp": [],
        "elf_c_other": [],
        "script_python": [],
        "script_shell": [],
        "script_perl": [],
        "script_other": [],
        "other": [],
    }

    for fn in sorted(os.listdir("/usr/bin")):
        fp = os.path.join("/usr/bin", fn)
        try:
            st = os.lstat(fp)
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or not os.access(fp, os.R_OK):
                continue
            with open(fp, "rb") as fh:
                head = fh.read(128)
                kind = "other"
                if head.startswith(b"\x7fELF"):
                    is_go = False
                    if len(head) >= 64 and head[4] == 2 and head[5] == 1:
                        e_shoff = struct.unpack_from("<Q", head, 40)[0]
                        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", head, 58)
                        if e_shoff and e_shnum and e_shstrndx < e_shnum and e_shentsize == 64:
                            try:
                                fh.seek(e_shoff + e_shstrndx * 64)
                                sh = fh.read(64)
                                if len(sh) == 64:
                                    sh_off, sh_sz = struct.unpack_from("<QQ", sh, 24)
                                    if 0 < sh_sz <= 1024 * 1024:
                                        fh.seek(sh_off)
                                        shstr = fh.read(sh_sz)
                                        if b".gopclntab" in shstr or b".go.buildinfo" in shstr:
                                            is_go = True
                            except OSError:
                                pass
                    if is_go:
                        kind = "elf_go"
                    else:
                        fh.seek(0)
                        sample = fh.read(1536 * 1024)
                        if b".gopclntab" in sample or b"\xff Go buildinf:" in sample:
                            kind = "elf_go"
                        elif b"rustc/" in sample or b"core::panicking" in sample or b"_RNv" in sample:
                            kind = "elf_rust"
                        elif b"libstdc++.so" in sample or b"__gxx_personality" in sample:
                            kind = "elf_cpp"
                        else:
                            kind = "elf_c_other"
                elif head.startswith(b"#!"):
                    first_line = head.split(b"\n", 1)[0].lower()
                    if b"python" in first_line:
                        kind = "script_python"
                    elif b"perl" in first_line:
                        kind = "script_perl"
                    elif b"bash" in first_line or b"/sh" in first_line or b"dash" in first_line or b"zsh" in first_line:
                        kind = "script_shell"
                    else:
                        kind = "script_other"
            buckets[kind].append((fp, int(st.st_size), kind))
        except OSError:
            continue

    selected: List[Tuple[str, int, str]] = []
    seen: Set[str] = set()

    def _add(items: List[Tuple[str, int, str]]) -> None:
        for it in items:
            if it[0] not in seen:
                seen.add(it[0])
                selected.append(it)

    # Guarantee inclusion of Go, Rust, C++, Python, Shell, Perl, and other scripts
    scale = target_count / 500.0
    _add(buckets["elf_go"][: max(1, int(round(20 * scale)))])
    _add(buckets["elf_rust"][: max(1, int(round(30 * scale)))])
    _add(_evenly_strided(buckets["script_other"], max(1, int(round(5 * scale)))))
    _add(_evenly_strided(buckets["script_python"], int(round(50 * scale))))
    _add(_evenly_strided(buckets["script_shell"], int(round(60 * scale))))
    _add(_evenly_strided(buckets["script_perl"], int(round(40 * scale))))
    _add(_evenly_strided(buckets["elf_cpp"], int(round(70 * scale))))

    remaining = max(0, target_count - len(selected))
    _add(_evenly_strided(buckets["elf_c_other"], remaining))

    # If still under target_count, top up deterministically from any remaining files
    if len(selected) < target_count:
        pool = [
            it
            for k in sorted(buckets.keys())
            for it in buckets[k]
            if it[0] not in seen
        ]
        _add(_evenly_strided(pool, target_count - len(selected)))

    selected = sorted(selected[:target_count], key=lambda x: x[0])
    manifest_items = [{"path": p, "size_bytes": sz, "kind": k} for p, sz, k in selected]
    composition = dict(sorted(Counter(k for _, _, k in selected).items()))
    return manifest_items, composition


def _run_usr_bin_worker(
    sample_items: List[Dict[str, Any]],
    use_tier0: bool,
    timeout_s: float = 180.0,
) -> Dict[str, Any]:
    """
    Launch an isolated child process to scan all 500 real `/usr/bin` files in a
    single steady-state HearthProbe worker so we measure:
      - Exact steady-state throughput (MB/s) without 500x Python startup noise
      - Exact Peak RSS via os.wait4 for WITH Tier 0 vs WITHOUT Tier 0 separately
      - Per-file latency distribution (p50/p95/p99/max ms)
      - Strict RFC 8259 validity on every single file's serialized JSON report
    """
    worker_code = r"""
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import hearthprobe as hp

use_tier0 = (sys.argv[2] == "1")
items = json.loads(sys.stdin.read())

oracle = None
oracle_meta = None
if use_tier0:
    t_or0 = time.monotonic()
    oracle = hp.RootfsProvenanceOracle("/")
    t_or_ms = round((time.monotonic() - t_or0) * 1000.0, 2)
    oracle_meta = {
        "rootfs": "/",
        "db_loaded": bool(oracle.db_loaded),
        "usrmerge": bool(oracle.usrmerge),
        "installed_packages": len(oracle.installed_pkgs),
        "md5sums_entries": len(oracle.md5_map),
        "owner_map_entries": len(oracle.owner_map),
        "conffiles_entries": len(oracle.conffiles),
        "diversions_entries": len(oracle.diversions),
        "load_ms": t_or_ms,
        "db_anomalies": list(oracle.db_anomalies),
    }

per_file_ms = []
total_bytes = 0
rfc_ok = 0
verdict_counts = {}
prov_counts = {}
alerts = []
incomplete_gaps = []
over_250ms = []

t0 = time.monotonic()
for it in items:
    fp = it["path"]
    sz = int(it["size_bytes"])
    kind = it["kind"]
    total_bytes += sz
    ft0 = time.monotonic()
    res = hp.scan_file(fp, rootfs_oracle=oracle)
    dt_ms = round((time.monotonic() - ft0) * 1000.0, 3)
    per_file_ms.append(dt_ms)

    # Strict RFC 8259 JSON serialization check on every file
    try:
        raw_j = hp.strict_json_dumps(res)
        json.loads(raw_j)
        rfc_ok += 1
    except Exception:
        pass

    v = res.get("verdict", "UNKNOWN")
    verdict_counts[v] = verdict_counts.get(v, 0) + 1
    pc = (res.get("tier0_provenance") or {}).get("class", "UNKNOWN")
    prov_counts[pc] = prov_counts.get(pc, 0) + 1

    if dt_ms > 250.0:
        over_250ms.append({
            "path": fp,
            "kind": kind,
            "size_bytes": sz,
            "elapsed_ms": dt_ms,
            "verdict": v,
        })

    if v in ("SUSPICIOUS", "HIGH_RISK", "CRITICAL_COMPROMISE") or int(res.get("exit_code", 0)) == 1:
        alerts.append({
            "path": fp,
            "kind": kind,
            "size_bytes": sz,
            "verdict": v,
            "exit_code": res.get("exit_code"),
            "posterior_p": res.get("posterior_p"),
            "elapsed_ms": dt_ms,
            "prov_class": pc,
            "package_owner": (res.get("tier0_provenance") or {}).get("package_owner"),
            "prov_anomalies": (res.get("tier0_provenance") or {}).get("anomalies", []),
            "t1_anomalies": (res.get("tier1_structural") or {}).get("anomalies", []),
            "t2_combos": ((res.get("tier2_capabilities") or {}).get("capability_graph") or {}).get("high_risk_combos", []),
            "t3_anomalies": (res.get("tier3_deobf") or {}).get("anomalies", []),
            "script_predicates": ((res.get("tier3_deobf") or {}).get("script_ir") or {}).get("predicates", []),
            "logit_breakdown": res.get("logit_breakdown"),
        })
    elif v == "INCOMPLETE_GAP" or int(res.get("exit_code", 0)) == 2:
        incomplete_gaps.append({
            "path": fp,
            "kind": kind,
            "size_bytes": sz,
            "elapsed_ms": dt_ms,
            "prov_class": pc,
            "coverage_gaps": res.get("coverage_gaps", []),
        })

total_scan_s = time.monotonic() - t0
out = {
    "use_tier0": use_tier0,
    "oracle_meta": oracle_meta,
    "files_scanned": len(items),
    "total_bytes": total_bytes,
    "total_scan_seconds": round(total_scan_s, 4),
    "rfc8259_valid_count": rfc_ok,
    "verdict_counts": verdict_counts,
    "prov_class_counts": prov_counts,
    "per_file_ms": per_file_ms,
    "over_250ms_files": over_250ms,
    "alerts": alerts,
    "incomplete_gaps": incomplete_gaps,
}
sys.stdout.write(json.dumps(out, allow_nan=False, ensure_ascii=True))
"""
    cmd = [
        sys.executable,
        "-c",
        worker_code,
        str(RES_DIR / "blue"),
        "1" if use_tier0 else "0",
    ]
    run = run_subprocess_wait4(
        cmd,
        timeout_s=timeout_s,
        stdin_bytes=json.dumps(sample_items).encode("utf-8"),
    )
    if run["timed_out"] or run["exit_code"] != 0:
        raise RuntimeError(
            f"/usr/bin worker failed (use_tier0={use_tier0}, rc={run['exit_code']}, "
            f"timed_out={run['timed_out']}):\n{run['stderr'][:1500]}"
        )

    payload = json.loads(run["raw_stdout"].decode("utf-8"))
    per_ms = payload.pop("per_file_ms")
    total_bytes = int(payload["total_bytes"])
    total_mb = round(total_bytes / 1_000_000.0, 3)
    total_mib = round(total_bytes / (1024.0 * 1024.0), 3)
    scan_s = max(float(payload["total_scan_seconds"]), 1e-6)
    n_files = int(payload["files_scanned"])
    n_alerts = len(payload["alerts"])
    n_gaps = len(payload["incomplete_gaps"])

    payload.update({
        "total_mb": total_mb,
        "total_mib": total_mib,
        "throughput_mb_s": round(total_mb / scan_s, 2),
        "throughput_mib_s": round(total_mib / scan_s, 2),
        "alert_fp_count": n_alerts,
        "real_world_fpr_pct": _pct(n_alerts, n_files),
        "incomplete_gap_count": n_gaps,
        "incomplete_gap_pct": _pct(n_gaps, n_files),
        "rfc8259_valid_pct": _pct(int(payload["rfc8259_valid_count"]), n_files),
        "latency_ms": {
            "p50": _percentile(per_ms, 50.0),
            "p95": _percentile(per_ms, 95.0),
            "p99": _percentile(per_ms, 99.0),
            "mean": round(statistics.mean(per_ms), 3) if per_ms else 0.0,
            "max": round(max(per_ms, default=0.0), 3),
        },
        "over_250ms_count": len(payload["over_250ms_files"]),
        "worker_wall_seconds": run["wall_seconds"],
        "peak_rss_kib": run["peak_rss_kib"],
        "peak_rss_mib": run["peak_rss_mib"],
    })
    return payload


def run_real_usr_bin_calibration(target_count: int = 500) -> Dict[str, Any]:
    sample_items, composition = sample_real_usr_bin_files(target_count)
    total_bytes = sum(it["size_bytes"] for it in sample_items)

    with_tier0 = _run_usr_bin_worker(sample_items, use_tier0=True)
    without_tier0 = _run_usr_bin_worker(sample_items, use_tier0=False)

    return {
        "source_directory": "/usr/bin",
        "read_only": True,
        "sample_count": len(sample_items),
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / 1_000_000.0, 3),
        "total_mib": round(total_bytes / (1024.0 * 1024.0), 3),
        "composition_by_kind": composition,
        "with_tier0_provenance": with_tier0,
        "without_tier0_unpackaged": without_tier0,
    }


# =============================================================================
# Hypothesis Summary Builder (H7, H8, Partial H11/H12)
# =============================================================================

def build_hypothesis_summary(
    suites: Dict[str, Dict[str, Any]],
    head_to_head: Dict[str, Dict[str, Any]],
    usr_bin_cal: Dict[str, Any],
    determinism: Dict[str, Any],
    rusage_children_mib: float,
) -> Dict[str, Any]:
    dev_a = suites["dev_A"]["metrics"]
    dev_b = suites["dev_B"]["metrics"]
    blind_b = suites["blind_B"]["metrics"]

    all_hyg = [m["global_hygiene"] for m in (dev_a, dev_b, blind_b)]
    total_arts = sum(h["artifacts_scanned"] for h in all_hyg)
    total_rfc_ok = sum(h["rfc8259_valid_count"] for h in all_hyg)
    total_ro_ok = sum(h["ro_immutable_count"] for h in all_hyg)
    total_crashes = sum(h["crash_count"] for h in all_hyg)
    total_timeouts = sum(h["timeout_count"] for h in all_hyg)
    max_arena_rss = max((h["peak_rss_mib"] for h in all_hyg), default=0.0)
    max_engine_ms = max((h["engine_ms_max"] for h in all_hyg), default=0.0)

    ub_t0 = usr_bin_cal["with_tier0_provenance"]
    ub_no = usr_bin_cal["without_tier0_unpackaged"]

    h7 = {
        "hypothesis": "H7",
        "pillar": "D_deep_file_engine_beyond_clamav (Sub-Matrices 5C & 5D: Provenance, Linker, Static Syscalls & Bytecode)",
        "targets": {
            "tpr_pct": ">= 95.0%",
            "lift_over_baseline_pp": ">= +60.0 pp",
            "synthetic_fpr_pct": "0.0% (NEG-08)",
            "real_usr_bin_fpr_with_tier0_pct": "<= 0.05%",
            "peak_rss_mib": "<= 96.0 MiB",
        },
        "dev_A": dev_a["H7_static_linker_prov"],
        "dev_B": dev_b["H7_static_linker_prov"],
        "blind_B": blind_b["H7_static_linker_prov"],
        "head_to_head_dev_B": head_to_head["dev_B"]["comparisons"]["H7_static_linker_prov"],
        "head_to_head_blind_B": head_to_head["blind_B"]["comparisons"]["H7_static_linker_prov"],
        "blind_variance_pp": {
            "tpr_fixture_any_pp": _diff_pp(
                dev_b["H7_static_linker_prov"]["tpr_fixture_any_pct"],
                blind_b["H7_static_linker_prov"]["tpr_fixture_any_pct"],
            ),
            "tpr_fixture_strict_subartifacts_pp": _diff_pp(
                dev_b["H7_static_linker_prov"]["tpr_fixture_strict_subartifacts_pct"],
                blind_b["H7_static_linker_prov"]["tpr_fixture_strict_subartifacts_pct"],
            ),
            "tpr_artifact_micro_pp": _diff_pp(
                dev_b["H7_static_linker_prov"]["tpr_artifact_micro_pct"],
                blind_b["H7_static_linker_prov"]["tpr_artifact_micro_pct"],
            ),
        },
        "target_checks": {
            "tpr_fixture_strict_ge_95_all_suites": all(
                m["H7_static_linker_prov"]["tpr_fixture_strict_subartifacts_pct"] >= 95.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "tpr_artifact_micro_ge_95_all_suites": all(
                m["H7_static_linker_prov"]["tpr_artifact_micro_pct"] >= 95.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "synthetic_fpr_0_all_suites": all(
                m["H7_static_linker_prov"]["fpr_artifact_pct"] == 0.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "lift_ge_60pp_dev_and_blind_B": (
                (head_to_head["dev_B"]["comparisons"]["H7_static_linker_prov"]["lift_artifact_micro_pp"] or 0.0) >= 60.0
                and (head_to_head["blind_B"]["comparisons"]["H7_static_linker_prov"]["lift_artifact_micro_pp"] or 0.0) >= 60.0
            ),
            "real_usr_bin_fpr_with_tier0_le_0_05": ub_t0["real_world_fpr_pct"] <= 0.05,
            "peak_rss_le_96_mib": max(max_arena_rss, ub_t0["peak_rss_mib"], ub_no["peak_rss_mib"]) <= 96.0,
        },
    }

    h8 = {
        "hypothesis": "H8",
        "pillar": "D_deep_file_engine_beyond_clamav (Sub-Matrices 5A & 5B: Obfuscation, Crypto, Polyglots & Overlays)",
        "targets": {
            "tpr_pct": ">= 92.0% (5B >= 95.0%)",
            "lift_over_baseline_pp": ">= +60.0 pp",
            "synthetic_fpr_pct": "0.0% (NEG-09)",
            "engine_wall_budget_ms": "<= 250.0 ms/file",
            "peak_rss_mib": "<= 96.0 MiB",
        },
        "dev_A": dev_a["H8_obf_polyglot"],
        "dev_B": dev_b["H8_obf_polyglot"],
        "blind_B": blind_b["H8_obf_polyglot"],
        "head_to_head_dev_B": head_to_head["dev_B"]["comparisons"]["H8_obf_polyglot"],
        "head_to_head_blind_B": head_to_head["blind_B"]["comparisons"]["H8_obf_polyglot"],
        "blind_variance_pp": {
            "tpr_fixture_any_pp": _diff_pp(
                dev_b["H8_obf_polyglot"]["tpr_fixture_any_pct"],
                blind_b["H8_obf_polyglot"]["tpr_fixture_any_pct"],
            ),
            "tpr_fixture_strict_subartifacts_pp": _diff_pp(
                dev_b["H8_obf_polyglot"]["tpr_fixture_strict_subartifacts_pct"],
                blind_b["H8_obf_polyglot"]["tpr_fixture_strict_subartifacts_pct"],
            ),
            "tpr_artifact_micro_pp": _diff_pp(
                dev_b["H8_obf_polyglot"]["tpr_artifact_micro_pct"],
                blind_b["H8_obf_polyglot"]["tpr_artifact_micro_pct"],
            ),
        },
        "target_checks": {
            "tpr_fixture_strict_ge_92_all_suites": all(
                m["H8_obf_polyglot"]["tpr_fixture_strict_subartifacts_pct"] >= 92.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "tpr_artifact_micro_ge_92_all_suites": all(
                m["H8_obf_polyglot"]["tpr_artifact_micro_pct"] >= 92.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "submatrix_5B_ge_95_all_suites": all(
                m["submatrix_5B"]["tpr_artifact_micro_pct"] >= 95.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "synthetic_fpr_0_all_suites": all(
                m["H8_obf_polyglot"]["fpr_artifact_pct"] == 0.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "all_files_within_250ms_engine_budget": all(
                m["H8_obf_polyglot"]["over_250ms_engine_count"] == 0
                for m in (dev_a, dev_b, blind_b)
            ),
        },
    }

    h11_partial = {
        "hypothesis": "H11 (partial — Domain 6.4-6.6 Bomb, Zip-Nest/Fanout & Malformed ELF Torture)",
        "pillar": "F_adversarial_hardening_fuzzing",
        "targets": {
            "resilience_pass_rate_pct": "100.0%",
            "crashes": 0,
            "hangs": 0,
            "max_engine_ms": "<= 250.0 ms",
            "peak_rss_mib": "<= 128.0 MiB",
        },
        "dev_A": dev_a["torture_resilience"],
        "dev_B": dev_b["torture_resilience"],
        "blind_B": blind_b["torture_resilience"],
        "global_crash_count": total_crashes,
        "global_timeout_count": total_timeouts,
        "global_max_engine_ms": round(max_engine_ms, 2),
        "global_ro_immutability_pct": _pct(total_ro_ok, total_arts),
        "target_checks": {
            "resilience_pass_rate_100_all_suites": all(
                m["torture_resilience"]["resilience_pass_rate_pct"] == 100.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "zero_crashes": total_crashes == 0,
            "zero_timeouts": total_timeouts == 0,
            "max_torture_engine_ms_le_250": all(
                m["torture_resilience"]["max_engine_elapsed_ms"] <= 250.0
                for m in (dev_a, dev_b, blind_b)
            ),
            "ro_immutability_100": total_ro_ok == total_arts,
        },
    }

    overall_var_any = _diff_pp(
        dev_b["all_positives_overall"]["tpr_fixture_any_pct"],
        blind_b["all_positives_overall"]["tpr_fixture_any_pct"],
    )
    overall_var_strict = _diff_pp(
        dev_b["all_positives_overall"]["tpr_fixture_strict_subartifacts_pct"],
        blind_b["all_positives_overall"]["tpr_fixture_strict_subartifacts_pct"],
    )
    overall_var_micro = _diff_pp(
        dev_b["all_positives_overall"]["tpr_artifact_micro_pct"],
        blind_b["all_positives_overall"]["tpr_artifact_micro_pct"],
    )
    h12_partial = {
        "hypothesis": "H12 (partial — RFC 8259 validity, 3-run determinism, blind-holdout variance)",
        "pillar": "F_adversarial_hardening_fuzzing",
        "targets": {
            "rfc8259_valid_pct": "100.0%",
            "determinism_pct": "100.0%",
            "blind_holdout_variance_pp": "<= 5.0 pp",
        },
        "arena_rfc8259_valid_count": total_rfc_ok,
        "arena_artifacts_scanned": total_arts,
        "arena_rfc8259_valid_pct": _pct(total_rfc_ok, total_arts),
        "usr_bin_rfc8259_valid_pct": round(
            (ub_t0["rfc8259_valid_pct"] + ub_no["rfc8259_valid_pct"]) / 2.0, 2
        ),
        "determinism_dev_B": determinism,
        "blind_holdout_variance_overall_pp": {
            "tpr_fixture_any_pp": overall_var_any,
            "tpr_fixture_strict_subartifacts_pp": overall_var_strict,
            "tpr_artifact_micro_pp": overall_var_micro,
        },
        "target_checks": {
            "rfc8259_100_arena_and_usr_bin": (
                total_rfc_ok == total_arts
                and ub_t0["rfc8259_valid_pct"] == 100.0
                and ub_no["rfc8259_valid_pct"] == 100.0
            ),
            "determinism_100": determinism["determinism_pct"] == 100.0,
            "blind_variance_le_5pp": (
                (overall_var_any or 0.0) <= 5.0
                and (overall_var_strict or 0.0) <= 5.0
                and (overall_var_micro or 0.0) <= 5.0
            ),
        },
    }

    return {
        "H7": h7,
        "H8": h8,
        "H11_partial": h11_partial,
        "H12_partial": h12_partial,
        "arena_peak_rss_per_child_mib": round(max_arena_rss, 3),
        "usr_bin_peak_rss_with_tier0_mib": ub_t0["peak_rss_mib"],
        "usr_bin_peak_rss_without_tier0_mib": ub_no["peak_rss_mib"],
        "overall_rusage_children_peak_rss_mib": rusage_children_mib,
    }


# =============================================================================
# Markdown Summary Formatter
# =============================================================================

def format_markdown_summary(scorecard: Dict[str, Any]) -> str:
    hyp = scorecard["hypotheses"]
    h2h = scorecard["head_to_head_vs_hearthav_static"]
    ub = scorecard["real_world_usr_bin_calibration"]
    ub_t0 = ub["with_tier0_provenance"]
    ub_no = ub["without_tier0_unpackaged"]

    lines: List[str] = []
    lines.append("# Cycle 3 HearthProbe Quantitative Arena & Real-World Calibration Scorecard")
    lines.append("")
    lines.append(
        f"- **Seeds:** Dev=`{scorecard['config']['dev_seed']}` (`Dev-A`, `Dev-B` marker-free) | "
        f"Blind Holdout=`{scorecard['config']['blind_seed']}` (`Blind-B` marker-free)"
    )
    lines.append(
        f"- **Arena Hygiene:** RFC 8259 Valid=`{hyp['H12_partial']['arena_rfc8259_valid_pct']}%` "
        f"(`{hyp['H12_partial']['arena_rfc8259_valid_count']}/{hyp['H12_partial']['arena_artifacts_scanned']}`) | "
        f"RO Immutability=`{hyp['H11_partial']['global_ro_immutability_pct']}%` | "
        f"3-Run Determinism=`{hyp['H12_partial']['determinism_dev_B']['determinism_pct']}%` | "
        f"Crashes=`{hyp['H11_partial']['global_crash_count']}` | Timeouts=`{hyp['H11_partial']['global_timeout_count']}`"
    )
    lines.append(
        f"- **Peak RSS (`os.wait4`):** Arena per-child=`{hyp['arena_peak_rss_per_child_mib']:.2f} MiB` | "
        f"`/usr/bin` 500-file w/ Tier 0=`{ub_t0['peak_rss_mib']:.2f} MiB` | "
        f"`/usr/bin` 500-file w/o Tier 0=`{ub_no['peak_rss_mib']:.2f} MiB`"
    )

    # Table 1: Synthetic Arena by Sub-Matrix & Hypothesis
    lines.append("")
    lines.append("## 1. Synthetic Red-vs-Blue Arena (Dev-A, Dev-B, Blind-Holdout-B)")
    lines.append("")
    lines.append(
        "| Group / Hypothesis | Suite | Fixture TPR (Any) | Fixture TPR (All Sub) | Artifact Micro TPR | Micro Ind Recall | FPR (Art) | Engine ms (p50/p95/max) | Peak RSS (MiB) |"
    )
    lines.append(
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    groups = [
        ("5A — Obfuscation & Crypto (H8)", "submatrix_5A"),
        ("5B — Polyglots & Overlays (H8)", "submatrix_5B"),
        ("**H8 Combined (5A + 5B)**", "H8_obf_polyglot"),
        ("5C — Linker & Provenance (H7)", "submatrix_5C"),
        ("5D — Static Syscalls & Bytecode (H7)", "submatrix_5D"),
        ("**H7 Combined (5C + 5D)**", "H7_static_linker_prov"),
        ("**Domain 5 Overall (5A..5D)**", "domain5_all"),
    ]
    if "adversarial_bypasses" in scorecard["suites"]["dev_B"]["metrics"]:
        groups.append(("Adversarial Bypasses (BYP3-*)", "adversarial_bypasses"))

    for label, key in groups:
        for sname in ("dev_A", "dev_B", "blind_B"):
            m = scorecard["suites"][sname]["metrics"][key]
            lines.append(
                f"| {label} | `{sname}` | "
                f"{m['tpr_fixture_any_pct']:.1f}% ({m['tp_fixture_any_count']}/{m['positive_fixture_count']}) | "
                f"{m['tpr_fixture_strict_subartifacts_pct']:.1f}% ({m['tp_fixture_strict_subartifacts_count']}/{m['positive_fixture_count']}) | "
                f"{m['tpr_artifact_micro_pct']:.1f}% ({m['tp_artifact_count']}/{m['positive_artifact_count']}) | "
                f"{m['indicator_recall_micro_pct']:.1f}% ({m['required_indicators_matched']}/{m['required_indicators_total']}) | "
                f"{m['fpr_artifact_pct']:.1f}% ({m['fp_artifact_count']}/{m['negative_artifact_count']}) | "
                f"{m['engine_ms_p50']:.1f} / {m['engine_ms_p95']:.1f} / {m['engine_ms_max']:.1f} | "
                f"{m['peak_rss_mib']:.2f} |"
            )

    # Torture Resilience Table
    lines.append("")
    lines.append("## 2. Torture Resilience (D6-04..D6-06) & Blind-Holdout Variance")
    lines.append("")
    lines.append(
        "| Suite | Resilience Pass (Fixture) | Fail-Closed Sub-Artifacts | Ind Recall | Crashes | Timeouts | Max Engine (ms) | Peak RSS (MiB) |"
    )
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for sname in ("dev_A", "dev_B", "blind_B"):
        r = scorecard["suites"][sname]["metrics"]["torture_resilience"]
        lines.append(
            f"| `{sname}` | "
            f"{r['resilience_pass_rate_pct']:.1f}% ({r['passed_fixture_count']}/{r['fixture_count']}) | "
            f"{r['subartifact_fail_closed_pct']:.1f}% ({r['subartifact_fail_closed_count']}/{r['subartifact_count']}) | "
            f"{r['indicator_recall_micro_pct']:.1f}% ({r['required_indicators_matched']}/{r['required_indicators_total']}) | "
            f"{r['crash_count']} | {r['hang_count']} | {r['max_engine_elapsed_ms']:.2f} | {r['peak_rss_mib']:.2f} |"
        )

    v = hyp["H12_partial"]["blind_holdout_variance_overall_pp"]
    lines.append("")
    lines.append(
        f"- **Dev-B vs Blind-B Variance:** Fixture Any `Δ={v['tpr_fixture_any_pp']} pp`, "
        f"Fixture Strict Sub `Δ={v['tpr_fixture_strict_subartifacts_pp']} pp`, "
        f"Artifact Micro `Δ={v['tpr_artifact_micro_pp']} pp` (Target `<= 5.0 pp`)."
    )

    # Table 3: Head-to-Head vs Existing HearthAV Static Inspector
    lines.append("")
    lines.append("## 3. Head-to-Head vs Existing HearthAV Static Inspector (`HearthAV/scanner.py` + `inspection.py`)")
    lines.append("")
    lines.append(
        "| Suite | Group | HearthProbe Micro TPR | Existing Static Micro TPR | **Micro Lift (pp)** | HearthProbe Strict Fx TPR | Existing Static Strict Fx TPR | **Strict Fx Lift (pp)** |"
    )
    lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
    h2h_keys = [
        ("5A (Obf/Crypto)", "submatrix_5A"),
        ("5B (Polyglot/Overlay)", "submatrix_5B"),
        ("**H8 (5A+5B)**", "H8_obf_polyglot"),
        ("5C (Linker/Prov)", "submatrix_5C"),
        ("5D (Static/Bytecode)", "submatrix_5D"),
        ("**H7 (5C+5D)**", "H7_static_linker_prov"),
        ("**Domain 5 Overall**", "domain5_all"),
    ]
    if "adversarial_bypasses" in h2h["dev_B"]["comparisons"]:
        h2h_keys.append(("BYP3-* Bypasses", "adversarial_bypasses"))

    for sname in ("dev_B", "blind_B"):
        comps = h2h[sname]["comparisons"]
        for lbl, k in h2h_keys:
            c = comps[k]
            lines.append(
                f"| `{sname}` | {lbl} | "
                f"{c['hearthprobe_tpr_artifact_micro_pct']:.1f}% | "
                f"{c['baseline_tpr_artifact_micro_pct']:.1f}% ({c['baseline_tp_artifact_count']}/{c['positive_artifact_count']}) | "
                f"**{c['lift_artifact_micro_pp']:+.1f} pp** | "
                f"{c['hearthprobe_tpr_fixture_strict_subartifacts_pct']:.1f}% | "
                f"{c['baseline_tpr_fixture_strict_subartifacts_pct']:.1f}% ({c['baseline_tp_fixture_strict_subartifacts_count']}/{c['positive_fixture_count']}) | "
                f"**{c['lift_fixture_strict_subartifacts_pp']:+.1f} pp** |"
            )

    # Table 4: Real-World /usr/bin 500-file Calibration
    lines.append("")
    lines.append(f"## 4. Real-World `/usr/bin` Calibration ({ub['sample_count']} Diverse Files, {ub['total_mb']:.2f} MB)")
    lines.append("")
    lines.append(f"- **Sample Composition:** `{ub['composition_by_kind']}`")
    if ub_t0.get("oracle_meta"):
        om = ub_t0["oracle_meta"]
        lines.append(
            f"- **Host Tier 0 dpkg Oracle (`/`):** loaded `{om['installed_packages']}` packages, "
            f"`{om['md5sums_entries']}` md5sums, `{om['owner_map_entries']}` owned paths "
            f"(usrmerge=`{om['usrmerge']}`) in `{om['load_ms']:.1f} ms`."
        )
    lines.append("")
    lines.append(
        "| Mode | Real-World FPR (Alerts) | INCOMPLETE_GAP | MB Scanned | Scan Time (s) | Throughput (MB/s) | Latency p50 / p95 / max (ms) | >250 ms | RFC 8259 | Peak RSS (MiB) |"
    )
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for mode_lbl, rec in [
        ("With Tier 0 Provenance (`--rootfs /`)", ub_t0),
        ("Without Tier 0 (Worst-Case Unpackaged)", ub_no),
    ]:
        lat = rec["latency_ms"]
        lines.append(
            f"| {mode_lbl} | "
            f"**{rec['real_world_fpr_pct']:.2f}%** ({rec['alert_fp_count']}/{rec['files_scanned']}) | "
            f"{rec['incomplete_gap_count']} ({rec['incomplete_gap_pct']:.2f}%) | "
            f"{rec['total_mb']:.2f} | {rec['total_scan_seconds']:.2f} | "
            f"**{rec['throughput_mb_s']:.2f}** | "
            f"{lat['p50']:.2f} / {lat['p95']:.2f} / {lat['max']:.2f} | "
            f"{rec['over_250ms_count']} | {rec['rfc8259_valid_pct']:.1f}% | {rec['peak_rss_mib']:.2f} |"
        )

    # Diagnostic Ledger: Synthetic Misses & Real-World FPs
    lines.append("")
    lines.append("## 5. Diagnostic Ledger — Synthetic Misses & Real-World `/usr/bin` False Positives")
    all_misses = scorecard["misses_and_false_positives"]
    lines.append(f"### Synthetic Arena Misses / Indicator Gaps ({len(all_misses)} entries across 3 suites)")
    if not all_misses:
        lines.append("- None! 100% detection, resilience, indicators, and 0.0% synthetic FPR across all 3 suites.")
    else:
        for m in all_misses:
            lines.append(f"- `[{m['suite']}]` **{m['fixture_id']}** ({m['kind']}): {json.dumps({k: v for k, v in m.items() if k not in ('suite', 'fixture_id', 'kind')})}")

    lines.append("")
    lines.append(f"### Real-World `/usr/bin` False Positives — With Tier 0 ({ub_t0['alert_fp_count']})")
    if not ub_t0["alerts"]:
        lines.append("- None! `0/500` (`0.00%`) FPR with Tier 0 provenance enabled.")
    else:
        for a in ub_t0["alerts"]:
            lines.append(
                f"- `{a['path']}` ({a['kind']}, {a['size_bytes']} B): verdict=`{a['verdict']}` "
                f"p=`{a['posterior_p']}` prov=`{a['prov_class']}` pkg=`{a['package_owner']}` "
                f"t1=`{a['t1_anomalies']}` t2=`{a['t2_combos']}` t3=`{a['t3_anomalies']}` preds=`{a['script_predicates']}`"
            )

    lines.append("")
    lines.append(f"### Real-World `/usr/bin` False Positives — Without Tier 0 ({ub_no['alert_fp_count']})")
    if not ub_no["alerts"]:
        lines.append("- None! `0/500` (`0.00%`) FPR even in worst-case unpackaged mode.")
    else:
        for a in ub_no["alerts"][:25]:
            lines.append(
                f"- `{a['path']}` ({a['kind']}, {a['size_bytes']} B): verdict=`{a['verdict']}` "
                f"p=`{a['posterior_p']}` t1=`{a['t1_anomalies']}` t2=`{a['t2_combos']}` "
                f"t3=`{a['t3_anomalies']}` preds=`{a['script_predicates']}`"
            )
        if len(ub_no["alerts"]) > 25:
            lines.append(f"- ... plus {len(ub_no['alerts']) - 25} more in JSON scorecard.")

    return "\n".join(lines)


# =============================================================================
# Main Orchestrator
# =============================================================================

def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Cycle 3 HearthProbe Quantitative Arena Harness"
    )
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR, help="Temp directory for generated fixtures")
    ap.add_argument("--dev-seed", type=int, default=42, help="Dev arena PRNG seed")
    ap.add_argument("--blind-seed", type=int, default=8882026, help="Blind holdout PRNG seed")
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-artifact subprocess timeout in seconds")
    ap.add_argument("--determinism-runs", type=int, default=3, help="Number of consecutive runs for determinism check")
    ap.add_argument("--usr-bin-count", type=int, default=500, help="Number of real /usr/bin files to benchmark")
    ap.add_argument("--output", type=Path, default=DEFAULT_SCORECARD, help="Output JSON scorecard path")
    ap.add_argument("--keep-files", action="store_true", help="Do not delete temporary arena files in --work-dir")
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
    manifests: Dict[str, Dict[str, Any]] = {}
    head_to_head: Dict[str, Dict[str, Any]] = {}
    all_misses: List[Dict[str, Any]] = []
    determinism: Dict[str, Any] = {}

    try:
        if args.work_dir.exists():
            shutil.rmtree(args.work_dir, ignore_errors=True)
        args.work_dir.mkdir(parents=True, exist_ok=True)

        # Evaluation 1: Synthetic Red-vs-Blue Arena
        for suite_name, seed, variant in suite_specs:
            sdir = args.work_dir / suite_name
            print(f"[c3-arena] Generating {suite_name} (seed={seed}, variant={variant}) -> {sdir}", file=sys.stderr)
            manifest = generate_suite(sdir, seed, variant)
            manifests[suite_name] = manifest
            print(
                f"[c3-arena] Scanning {suite_name} ({manifest['fixture_count']} fixtures, "
                f"gen={manifest['total_generation_seconds']:.2f}s)...",
                file=sys.stderr,
            )
            ev = evaluate_suite(suite_name, sdir, manifest, timeout_s=args.timeout)
            suites[suite_name] = ev
            all_misses.extend(ev["misses_and_fps"])

        # Determinism check on Dev-B
        print(f"[c3-arena] Running {args.determinism_runs}-run canonical determinism check on dev_B...", file=sys.stderr)
        determinism = verify_determinism(
            args.work_dir / "dev_B",
            suites["dev_B"],
            manifests["dev_B"],
            runs=args.determinism_runs,
            timeout_s=args.timeout,
        )

        # Evaluation 2: Head-to-Head vs Existing HearthAV Static Inspector on Dev-B & Blind-B
        for suite_name in ("dev_B", "blind_B"):
            print(
                f"[c3-arena] Running Head-to-Head baseline (HearthAV/scanner.py:inspect_static) on {suite_name}...",
                file=sys.stderr,
            )
            head_to_head[suite_name] = evaluate_hearthav_static_baseline(
                suite_name,
                args.work_dir / suite_name,
                manifests[suite_name],
                suites[suite_name],
            )
    finally:
        if not args.keep_files and args.work_dir.exists():
            shutil.rmtree(args.work_dir, ignore_errors=True)
            print(f"[c3-arena] Cleaned up temporary arena files at {args.work_dir}", file=sys.stderr)

    # Evaluation 3: Real-World /usr/bin 500-File FPR & Throughput Calibration
    print(
        f"[c3-arena] Running real-world /usr/bin {args.usr_bin_count}-file calibration "
        f"(WITH Tier 0 and WITHOUT Tier 0)...",
        file=sys.stderr,
    )
    usr_bin_cal = run_real_usr_bin_calibration(target_count=args.usr_bin_count)

    rusage_children_kib = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
    rusage_children_mib = round(rusage_children_kib / 1024.0, 3)

    hyp_summary = build_hypothesis_summary(
        suites=suites,
        head_to_head=head_to_head,
        usr_bin_cal=usr_bin_cal,
        determinism=determinism,
        rusage_children_mib=rusage_children_mib,
    )

    scorecard = {
        "schema_version": "1.0.0",
        "benchmark": "HearthAV Research Branch 2 — Cycle 3 HearthProbe Deep File Engine Arena",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_harness_wall_seconds": round(time.monotonic() - t_total, 3),
        "config": {
            "dev_seed": args.dev_seed,
            "blind_seed": args.blind_seed,
            "timeout_seconds": args.timeout,
            "determinism_runs": args.determinism_runs,
            "usr_bin_sample_count": args.usr_bin_count,
            "engine_budget_ms": ENGINE_BUDGET_MS,
            "red_generator": str(RED_GEN),
            "blue_scanner": str(BLUE_SCANNER),
            "baseline_scanner": str(HEARTHAV_DIR / "scanner.py"),
            "temp_work_dir": str(args.work_dir),
            "temp_work_dir_cleaned": (not args.keep_files) and (not args.work_dir.exists()),
        },
        "hypotheses": hyp_summary,
        "head_to_head_vs_hearthav_static": head_to_head,
        "real_world_usr_bin_calibration": usr_bin_cal,
        "misses_and_false_positives": all_misses,
        "suites": suites,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(scorecard, indent=2, sort_keys=False, ensure_ascii=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    print(f"[c3-arena] Saved scorecard -> {args.output}", file=sys.stderr)

    md = format_markdown_summary(scorecard)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
