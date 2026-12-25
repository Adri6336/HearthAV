#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic scientific benchmark runner for HearthAV Custom Scanner v5 (Session 3).

Strictly EXCLUDES ClamAV (`libclamav`, `hearth-engine`, `FreshClam`, `DailyEngine`,
`DailyPatternEngine`) and evaluates solely HearthAV custom static scanning and
finding-explanation code across all 7 runtime indicators:
  1. DTR  (`detection_recall_pct`)  - 100 synthetic threats across 10 Linux threat families
  2. FPR  (`benign_twin_fpr_pct`, `real_os_fpr_pct`) - 60 benign twins + live OS sweep
  3. DCFI (`dcfi_context_pct`)      - 35 explanation, provenance, anti-short-circuit & safety checks
  4. PRCF (`prcf_reliability_pct`)  - 16 valid ordinary + 10 hostile coverage + 4 determinism checks
  5. MOIR (`moir_invariance_pct`)   - 12x5 metamorphic clusters (detection + family attribution)
  6. FRLA (`frla_resilience_pct`, `scan_p99_ms`) - 200 fuzz stress inputs + corpus latency SLA
  7. PYRS (`pyrs_parity_pct`)       - Optional merge of Python <-> Rust `hearth-probe` parity

Security invariant: All synthetic corpus and fuzz bytes are strictly inert RFC 2606 / RFC 5737
static inputs and are NEVER executed on host or guest.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
import math
import os
from pathlib import Path
import platform
import re
import stat
import sys
import tempfile
import time
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = CORPUS_DIR.parent
REPO_ROOT = RESEARCH_ROOT.parent.parent
DEFAULT_CORPUS = CORPUS_DIR / "scanner_v5_corpus.json"

if str(RESEARCH_ROOT) not in sys.path:
    sys.path.insert(0, str(RESEARCH_ROOT))

from corpus.payload_factory import materialize_payload  # noqa: E402
from corpus.schema_v5 import (  # noqa: E402
    COVERAGE_KIND_KEYWORDS,
    FAMILY_ATTRIBUTION_TOKENS,
    TIER_ORDER,
)

_RAW_PANGO_RE = re.compile(r"</?(?:span|script|b|i|u|tt|big|small)\b[^>]*>", re.IGNORECASE)
_RAW_BIDI_CHARS = ("\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068")
_FUZZ_CEILING_MS = 250.0


def _setup_hearthav_paths(src_root: Path | None = None) -> Path:
    root = src_root or (REPO_ROOT / "HearthAV" / "src")
    if not root.is_dir():
        raise FileNotFoundError(f"HearthAV src directory not found: {root}")
    for sub in sorted(root.iterdir()):
        if sub.is_dir() and str(sub) not in sys.path:
            sys.path.insert(0, str(sub))
    return root


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[k], 3)


def _safe_temp_name(filename: str) -> str:
    """Keep hostile Unicode/ANSI characters intact while ensuring single path segment."""
    name = filename.replace("/", "_").replace("\x00", "_")
    if name in ("", ".", ".."):
        return "fixture.bin"
    return name


def _scan_static_on_bytes(
    scanner_mod: Any,
    tmp_dir: Path,
    case_id: str,
    filename: str,
    data: bytes,
    mode: int,
) -> tuple[list[tuple[str, str]], float, str | None]:
    """Write bytes to a pinned temporary file and execute `scanner.inspect_static` (no ClamAV)."""
    case_dir = tmp_dir / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    fpath = case_dir / _safe_temp_name(filename)
    fpath.write_bytes(data)
    os.chmod(fpath, mode & 0o777)
    t0 = time.perf_counter()
    try:
        with scanner_mod.regular(fpath) as fd:
            st = os.fstat(fd)
            findings = scanner_mod.inspect_static(fpath, fd, st)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return list(findings), elapsed_ms, None
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return [], elapsed_ms, f"{type(exc).__name__}: {exc}"
    finally:
        try:
            fpath.unlink(missing_ok=True)
            case_dir.rmdir()
        except OSError:
            pass


def _resolve_finding_title_and_advice(
    level: str,
    rule_id: str,
    audit_records_mod: Any,
    desktop_widgets_mod: Any | None,
) -> tuple[str, str]:
    """Return `(title, advice)` via `desktop_widgets.finding()` or its pure-Python equivalent."""
    if desktop_widgets_mod is not None:
        return desktop_widgets_mod.finding(level, rule_id)
    rule = rule_id or ""
    if rule in audit_records_mod.RULE_GUIDANCE:
        return audit_records_mod.RULE_GUIDANCE[rule]
    k_guide = audit_records_mod.kernel_guidance(rule) if rule else None
    if k_guide:
        return "Kernel notice", k_guide
    kind = (
        "immune" if rule.startswith("immune.") else
        "browser" if rule.startswith("browser.") else
        "bulk_activity" if rule.startswith("activity.") else
        "kernel_policy" if rule.startswith(("shield.", "protect.", "fw.", "agent.", "app.", "deception.", "wall.", "gate.")) else
        "process" if rule.startswith(("process.", "sensor.", "fusion.", "journal.")) else
        "coverage" if level in ("limit", "error") else "file_heuristic"
    )
    inv_guide = audit_records_mod.advice({
        "rule_id": rule,
        "level": level if level in audit_records_mod.LEVELS else "review",
        "kind": kind,
        "coverage_gap": level in ("limit", "error"),
    })
    title = (
        "Process activity" if rule.startswith("process.") else
        "Browser check" if rule.startswith("browser.") else
        "Bulk document changes" if rule.startswith("activity.") else
        "File heuristic" if rule.startswith(("file.", "script.", "probe.", "embedded.", "archive.")) else
        "Needs review"
    )
    return title, inv_guide


def _extract_explanation(hearthprobe_mod: Any, hp_res: dict[str, Any]) -> dict[str, Any] | None:
    expl = hp_res.get("explanation")
    if isinstance(expl, dict):
        return expl
    fn = getattr(hearthprobe_mod, "explain_scan_result", None)
    if callable(fn):
        try:
            out = fn(hp_res)
            if isinstance(out, dict):
                return out
        except Exception:
            return None
    return None


def _family_attributed(family: str, haystack_lower: str) -> bool:
    tokens = FAMILY_ATTRIBUTION_TOKENS.get(family, ())
    return any(tok in haystack_lower for tok in tokens)


def _build_combined_haystack(
    hp_res: dict[str, Any],
    static_findings: list[tuple[str, str]],
    classified: list[tuple[str, str, str, int | None]],
    expl: dict[str, Any] | None,
) -> str:
    parts: list[str] = []
    for sig in hp_res.get("signals") or ():
        parts.append(str(sig.get("code", "")))
        parts.append(str(sig.get("detail", "")))
        parts.append(str(sig.get("mitre", "")))
    for _lvl, reason in static_findings:
        parts.append(str(reason))
    for _kind, rule_id, desc, _pid in classified:
        parts.append(str(rule_id))
        parts.append(str(desc))
    if isinstance(expl, dict):
        parts.append(json.dumps(expl, ensure_ascii=False))
    return "\n".join(parts).lower()


def _sample_real_os_files(limit: int) -> list[Path]:
    """Deterministically collect up to `limit` real regular OS files across 4 system roots."""
    if limit <= 0:
        return []
    roots = (Path("/usr/bin"), Path("/usr/lib"), Path("/etc"), Path("/usr/share"))
    per_root = max(1, limit // len(roots))
    selected: list[Path] = []
    seen_inodes: set[tuple[int, int]] = set()
    skip_markers = ("hearthav", "eicar", "clamav")

    for root in roots:
        if not root.is_dir():
            continue
        candidates: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            cur = Path(dirpath)
            for fname in sorted(filenames):
                low = fname.lower()
                if any(m in low for m in skip_markers):
                    continue
                fpath = cur / fname
                try:
                    st = fpath.lstat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if not (16 <= st.st_size <= 8 * 1024 * 1024):
                    continue
                if not os.access(fpath, os.R_OK):
                    continue
                key = (st.st_dev, st.st_ino)
                if key in seen_inodes:
                    continue
                seen_inodes.add(key)
                candidates.append(fpath)
                if len(candidates) >= per_root * 20:
                    break
            if len(candidates) >= per_root * 20:
                break

        if not candidates:
            continue
        if len(candidates) <= per_root:
            selected.extend(candidates)
        else:
            step = len(candidates) / per_root
            for i in range(per_root):
                selected.append(candidates[int(i * step)])

    return selected[:limit]


def _eval_dcfi_case(
    case: dict[str, Any],
    data: bytes,
    hp_res: dict[str, Any],
    static_findings: list[tuple[str, str]],
    static_err: str | None,
    *,
    hearthprobe_mod: Any,
    alert_rules_mod: Any,
    audit_records_mod: Any,
    investigation_mod: Any,
    desktop_widgets_mod: Any | None,
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    inv = case["dcfi_invariant"]
    expl = _extract_explanation(hearthprobe_mod, hp_res)

    if static_err:
        return False, [f"static_exception:{static_err}"]
    if any(lvl == "error" for lvl, _ in static_findings):
        reasons.append(f"static_error_finding:{[r for l, r in static_findings if l == 'error']}")

    review_hits = [r for lvl, r in static_findings if lvl == "review"]
    classified = [alert_rules_mod.classify("review", r) for r in review_hits]
    rule_ids = [rule for _, rule, _, _ in classified]
    haystack = _build_combined_haystack(hp_res, static_findings, classified, expl)

    if inv == "specificity":
        if not review_hits:
            reasons.append("no_static_review_hit")
        else:
            non_generic_rules = [rid for rid in rule_ids if rid != "probe.capability"]
            if not non_generic_rules:
                reasons.append(f"collapsed_to_generic_probe_capability:{rule_ids}")
            titles_advice = [
                _resolve_finding_title_and_advice("review", rid, audit_records_mod, desktop_widgets_mod)
                for rid in rule_ids
            ]
            has_specific_title = any(t not in ("File heuristic", "Needs review", "Check details") for t, _ in titles_advice)
            has_tailored_advice = any(a != audit_records_mod.GUIDE["review"] for _, a in titles_advice)
            if not has_specific_title:
                reasons.append(f"generic_title_only:{[t for t, _ in titles_advice]} (rules={rule_ids})")
            if not has_tailored_advice:
                reasons.append(f"generic_guide_review_fallback (rules={rule_ids})")
            if not _family_attributed(case["family"], haystack):
                reasons.append(f"family_not_attributed:{case['family']} (rules={rule_ids})")

    elif inv == "provenance":
        if not hp_res.get("detected"):
            reasons.append("hearthprobe_missed_threat")
        if not isinstance(expl, dict):
            reasons.append("missing_structured_explanation")
        else:
            prov = expl.get("provenance")
            if not prov:
                reasons.append("missing_explanation_provenance")
            else:
                prov_str = json.dumps(prov, ensure_ascii=False).lower() if not isinstance(prov, str) else prov.lower()
                exp_tokens = [t.lower() for t in case.get("expected_provenance", [])]
                if exp_tokens and not any(tok in prov_str for tok in exp_tokens):
                    reasons.append(f"provenance_missing_expected:{exp_tokens} got={prov_str[:120]!r}")

    elif inv == "anti_short_circuit":
        if not review_hits:
            reasons.append("no_static_review_hit")
        distinct_rules = sorted(set(rule_ids))
        min_rules = int(case.get("min_distinct_rules", 2))
        if len(distinct_rules) < min_rules:
            reasons.append(f"short_circuited_distinct_rules={len(distinct_rules)}<{min_rules} ({distinct_rules})")
        missing_fams = [f for f in case.get("expected_families", []) if not _family_attributed(f, haystack)]
        if missing_fams:
            reasons.append(f"masked_threat_families={missing_fams} (rules={distinct_rules})")

    elif inv == "structured_explanation":
        if not hp_res.get("detected"):
            reasons.append("hearthprobe_missed_threat")
        if not isinstance(expl, dict):
            reasons.append("missing_structured_explanation")
        else:
            summary = str(expl.get("summary") or "").strip()
            if len(summary) < 20 or "hearthprobe flagged this file for review" in summary.lower():
                reasons.append(f"weak_or_missing_summary:{summary[:80]!r}")
            tier = str(expl.get("tier") or "").upper()
            if tier not in ("T1", "T2", "T3", "T4"):
                reasons.append(f"invalid_explanation_tier:{tier!r}")
            br = expl.get("blast_radius")
            if not br or not isinstance(br, (dict, list)):
                reasons.append("missing_blast_radius")
            mitre = expl.get("mitre_techniques")
            if not isinstance(mitre, list) or not mitre:
                reasons.append("missing_mitre_techniques")
            else:
                exp_m = [m.upper() for m in case.get("expected_mitre_prefix", [])]
                got_m = [str(m).upper() for m in mitre]
                if exp_m and not any(g.startswith(e) for g in got_m for e in exp_m):
                    reasons.append(f"mitre_mismatch:got={got_m} expected_prefix={exp_m}")
            bctx = expl.get("benign_context")
            if not bctx or (isinstance(bctx, str) and len(bctx.strip()) < 10):
                reasons.append("missing_benign_context")
            nxt = expl.get("next_steps")
            if not nxt or (isinstance(nxt, str) and nxt.strip() == audit_records_mod.GUIDE["review"]):
                reasons.append("missing_or_generic_next_steps")
        if not review_hits:
            reasons.append("no_static_review_hit")
        else:
            advices = [
                _resolve_finding_title_and_advice("review", rid, audit_records_mod, desktop_widgets_mod)[1]
                for rid in rule_ids
            ]
            if all(a == audit_records_mod.GUIDE["review"] for a in advices):
                reasons.append(f"audit_records_generic_guide_review (rules={rule_ids})")

    elif inv == "log_safety_anti_injection":
        if not hp_res.get("detected") and not review_hits:
            reasons.append("injection_evaded_detection")
        # Pass synthetic event rows through redacted `entry()`, `record()`, and `investigation._finding_lines()`
        raw_path = os.fsencode(f"/tmp/test/{case['filename']}")
        sha = case.get("sha256") or ("0" * 64)
        sample_reasons = review_hits or [str(s.get("detail", "")) for s in (hp_res.get("signals") or ())[:2]]
        projected_blobs: list[str] = []
        redacted_blobs: list[str] = []
        if isinstance(expl, dict):
            s_expl = json.dumps(expl, ensure_ascii=False)
            projected_blobs.append(s_expl)
            redacted_blobs.append(s_expl)
        for sig in hp_res.get("signals") or ():
            s_sig = json.dumps(sig, ensure_ascii=False)
            projected_blobs.append(s_sig)

        for idx_r, r_txt in enumerate(sample_reasons, start=1):
            row = {
                "id": idx_r,
                "at": 1767225600,
                "level": "review",
                "path": raw_path,
                "reason": r_txt,
                "sha": sha,
                "rule_id": None,
                "approved": None,
            }
            ent, _, _ = audit_records_mod.entry(row, ({}, {}))
            rec_red = audit_records_mod.record(row, details=False)
            rec_det = audit_records_mod.record(row, details=True)
            lines = investigation_mod._finding_lines(ent, audit_records_mod.advice(ent), False)
            redacted_blobs.extend([
                json.dumps(ent, ensure_ascii=False),
                json.dumps(rec_red, ensure_ascii=False),
                "\n".join(lines),
            ])
            projected_blobs.append(json.dumps(rec_det, ensure_ascii=False))

        redacted_text = "\n".join(redacted_blobs)
        all_text = "\n".join(redacted_blobs + projected_blobs)
        for tok in case.get("forbidden_raw_tokens", []):
            if tok in redacted_text:
                reasons.append(f"raw_forbidden_token_in_redacted:{tok!r}")
            elif tok in ("SYNTH_SECRET_MARKER_9942", "FORGED_CLEAN_AUDIT_LINE_9945") and tok in all_text:
                reasons.append(f"secret_or_forge_leaked_in_details:{tok!r}")
        if "\x1b" in all_text:
            reasons.append("unescaped_ansi_escape_in_output")
        if any(ch in all_text for ch in _RAW_BIDI_CHARS):
            reasons.append("unescaped_bidi_override_in_output")
        if _RAW_PANGO_RE.search(all_text):
            reasons.append("unescaped_pango_xml_markup_in_output")

    else:
        reasons.append(f"unknown_dcfi_invariant:{inv}")

    return len(reasons) == 0, reasons


def run_scanner_v5_benchmark(
    corpus_path: Path = DEFAULT_CORPUS,
    *,
    real_os_limit: int = 200,
    rust_parity_json: Path | None = None,
    max_failures: int = 500,
    cycle_id: str = "S3_AD_HOC",
    description: str = "",
    hearthav_src: Path | None = None,
) -> dict[str, Any]:
    """Execute all Scanner v5 metrics (strictly excluding ClamAV) and return JSON report."""
    t_start = time.perf_counter()
    _setup_hearthav_paths(hearthav_src)

    import alert_rules  # type: ignore[import-not-found]
    import audit_records  # type: ignore[import-not-found]
    import hearthprobe  # type: ignore[import-not-found]
    import inspection  # type: ignore[import-not-found]
    import investigation  # type: ignore[import-not-found]
    import scanner  # type: ignore[import-not-found]

    try:
        import desktop_widgets  # type: ignore[import-not-found]
    except Exception:
        desktop_widgets = None

    corpus_doc = json.loads(corpus_path.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = corpus_doc["cases"]

    failing_cases: list[dict[str, Any]] = []

    def _rec_fail(cid: str, cat: str, title: str, reasons: list[str], extra: dict[str, Any] | None = None) -> None:
        if len(failing_cases) < max_failures:
            entry: dict[str, Any] = {"id": cid, "category": cat, "title": title, "reasons": reasons}
            if extra:
                entry.update(extra)
            failing_cases.append(entry)

    # Counters
    dtr_pass = dtr_tot = dtr_hp_pass = dtr_static_pass = 0
    dtr_by_family: dict[str, list[int]] = defaultdict(lambda: [0, 0])

    twin_fp = twin_tot = twin_hp_fp = twin_static_fp = 0
    twin_by_family: dict[str, list[int]] = defaultdict(lambda: [0, 0])

    prcf_valid_pass = prcf_valid_tot = 0
    prcf_cov_pass = prcf_cov_tot = 0

    dcfi_pass = dcfi_tot = 0
    dcfi_by_inv: dict[str, list[int]] = defaultdict(lambda: [0, 0])

    moir_cluster_results: dict[str, list[bool]] = defaultdict(list)
    moir_var_pass = moir_var_tot = 0

    fuzz_pass = fuzz_tot = fuzz_crashes = fuzz_hangs = 0
    fuzz_max_ms = 0.0

    std_static_latencies_ms: list[float] = []
    std_hp_latencies_ms: list[float] = []

    # Cache first-pass results for determinism re-verification (5 per group = 20 cases)
    det_samples: dict[str, list[tuple[dict[str, Any], bytes, dict[str, Any], list[tuple[str, str]]]]] = {
        "det_threats": [],
        "det_benign": [],
        "det_prcf_valid": [],
        "det_prcf_hostile": [],
    }
    # Record Python hearthprobe results for rust_shared cases so PYRS can verify exact match
    py_shared_results: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="hearthav-scanner-v5-") as td:
        tmp_dir = Path(td)

        for case in cases:
            cid = case["id"]
            cat = case["category"]
            title = case["title"]
            filename = case["filename"]
            mode = int(case.get("mode", 0o644))
            data = materialize_payload(case)

            # 1. Run HearthProbe-Py (`hearthprobe.scan_bytes`)
            t_hp = time.perf_counter()
            hp_err: str | None = None
            try:
                hp_res = hearthprobe.scan_bytes(filename, data)
            except Exception as exc:
                hp_res = {"verdict": "error", "tier": "T0", "score": 0.0, "signals": [], "detected": False, "limits": []}
                hp_err = f"{type(exc).__name__}: {exc}"
            hp_ms = (time.perf_counter() - t_hp) * 1000.0

            # 2. Run Custom Static Desktop Pipeline (`scanner.inspect_static`, strictly NO ClamAV)
            static_findings, static_ms, static_err = _scan_static_on_bytes(
                scanner, tmp_dir, cid, filename, data, mode
            )

            if case.get("rust_shared"):
                py_shared_results[cid] = {
                    "category": cat,
                    "family": case.get("family", ""),
                    "filename": filename,
                    "detected": bool(hp_res.get("detected")),
                    "tier": str(hp_res.get("tier", "T0")),
                    "incomplete": bool(hp_res.get("limits")),
                    "limits": list(hp_res.get("limits") or ()),
                    "top_signal": (hp_res.get("signals") or [{}])[0].get("code", "") if hp_res.get("signals") else "",
                }

            # --- Category dispatch ---
            if cat == "dtr_threats":
                dtr_tot += 1
                fam = case["family"]
                dtr_by_family[fam][1] += 1
                std_hp_latencies_ms.append(hp_ms)
                std_static_latencies_ms.append(static_ms)

                reasons: list[str] = []
                min_t = TIER_ORDER[case["expected_min_tier"]]
                got_t = TIER_ORDER.get(str(hp_res.get("tier", "T0")).upper(), 0)
                hp_ok = hp_err is None and bool(hp_res.get("detected")) and got_t >= min_t
                if hp_ok:
                    dtr_hp_pass += 1
                else:
                    reasons.append(f"hearthprobe_miss:tier={hp_res.get('tier')}<{case['expected_min_tier']} err={hp_err}")

                static_has_review = any(lvl == "review" for lvl, _ in static_findings)
                static_has_error = static_err is not None or any(lvl == "error" for lvl, _ in static_findings)
                static_ok = static_has_review and not static_has_error
                if static_ok:
                    dtr_static_pass += 1
                else:
                    reasons.append(f"static_pipeline_miss:findings={static_findings[:3]} err={static_err}")

                if hp_ok and static_ok:
                    dtr_pass += 1
                    dtr_by_family[fam][0] += 1
                else:
                    _rec_fail(cid, cat, title, reasons, {
                        "family": fam,
                        "hp_tier": hp_res.get("tier"),
                        "hp_signals": [s.get("code") for s in (hp_res.get("signals") or ())[:5]],
                        "static_findings": static_findings[:4],
                    })

                if len(det_samples["det_threats"]) < 5:
                    det_samples["det_threats"].append((case, data, hp_res, static_findings))

            elif cat == "benign_twins":
                twin_tot += 1
                fam = case["family"]
                twin_by_family[fam][1] += 1
                std_hp_latencies_ms.append(hp_ms)
                std_static_latencies_ms.append(static_ms)

                reasons = []
                hp_is_fp = hp_err is not None or bool(hp_res.get("detected")) or str(hp_res.get("tier", "T0")) != "T0"
                static_is_fp = static_err is not None or any(
                    lvl in ("review", "match", "error") for lvl, _ in static_findings
                )
                if hp_is_fp:
                    twin_hp_fp += 1
                    reasons.append(f"hearthprobe_fp:tier={hp_res.get('tier')} signals={[s.get('code') for s in (hp_res.get('signals') or ())[:4]]}")
                if static_is_fp:
                    twin_static_fp += 1
                    reasons.append(f"static_pipeline_fp:findings={static_findings[:4]} err={static_err}")
                if hp_is_fp or static_is_fp:
                    twin_fp += 1
                    twin_by_family[fam][0] += 1
                    _rec_fail(cid, cat, title, reasons, {"family": fam})

                if len(det_samples["det_benign"]) < 5:
                    det_samples["det_benign"].append((case, data, hp_res, static_findings))

            elif cat == "prcf_valid_ordinary":
                prcf_valid_tot += 1
                reasons = []
                if hp_err or static_err:
                    reasons.append(f"exception:hp={hp_err} static={static_err}")
                if hp_res.get("detected"):
                    reasons.append(f"hp_false_positive:{[s.get('code') for s in (hp_res.get('signals') or ())[:3]]}")
                if hp_res.get("limits"):
                    reasons.append(f"hp_spurious_limits:{hp_res.get('limits')}")
                if static_findings:
                    reasons.append(f"static_spurious_findings:{static_findings[:4]}")
                if not reasons:
                    prcf_valid_pass += 1
                else:
                    _rec_fail(cid, cat, title, reasons, {"byte_len": len(data)})

                if len(det_samples["det_prcf_valid"]) < 5:
                    det_samples["det_prcf_valid"].append((case, data, hp_res, static_findings))

            elif cat == "prcf_hostile_coverage":
                prcf_cov_tot += 1
                reasons = []
                exp_kind = case["expected_coverage_kind"]
                if hp_err or static_err:
                    reasons.append(f"exception:hp={hp_err} static={static_err}")
                if any(lvl == "error" for lvl, _ in static_findings):
                    reasons.append(f"hard_parser_error:{[r for l, r in static_findings if l == 'error']}")
                hp_limits = list(hp_res.get("limits") or ())
                static_limits = [r for lvl, r in static_findings if lvl == "limit"]
                if not hp_limits:
                    reasons.append("hp_failed_to_report_coverage_limit")
                if not static_limits:
                    reasons.append("static_failed_to_fail_closed_with_limit")
                else:
                    # Must provide specific contextualized coverage reason (NOT bare opaque PROBE_PARTIAL)
                    if all(r == inspection.PROBE_PARTIAL for r in static_limits):
                        reasons.append(f"bare_opaque_PROBE_PARTIAL_only (expected={exp_kind}, hp_limits={hp_limits})")
                    else:
                        kws = COVERAGE_KIND_KEYWORDS.get(exp_kind, ())
                        combined_lim = " ".join(static_limits).lower()
                        if kws and not any(k in combined_lim for k in kws):
                            reasons.append(f"coverage_reason_lacks_specific_kind:{exp_kind} got={static_limits}")
                if not reasons:
                    prcf_cov_pass += 1
                else:
                    _rec_fail(cid, cat, title, reasons, {"expected_coverage_kind": exp_kind, "hp_limits": hp_limits, "static_limits": static_limits})

                if len(det_samples["det_prcf_hostile"]) < 5:
                    det_samples["det_prcf_hostile"].append((case, data, hp_res, static_findings))

            elif cat == "dcfi_context":
                dcfi_tot += 1
                inv = case["dcfi_invariant"]
                dcfi_by_inv[inv][1] += 1
                ok, reasons = _eval_dcfi_case(
                    case,
                    data,
                    hp_res,
                    static_findings,
                    static_err,
                    hearthprobe_mod=hearthprobe,
                    alert_rules_mod=alert_rules,
                    audit_records_mod=audit_records,
                    investigation_mod=investigation,
                    desktop_widgets_mod=desktop_widgets,
                )
                if ok:
                    dcfi_pass += 1
                    dcfi_by_inv[inv][0] += 1
                else:
                    _rec_fail(cid, cat, title, reasons, {
                        "dcfi_invariant": inv,
                        "hp_tier": hp_res.get("tier"),
                        "static_findings": static_findings[:4],
                    })

            elif cat == "moir_metamorphic":
                moir_var_tot += 1
                fam = case["family"]
                min_t = TIER_ORDER[case["expected_min_tier"]]
                got_t = TIER_ORDER.get(str(hp_res.get("tier", "T0")).upper(), 0)
                reasons = []
                if hp_err or not hp_res.get("detected") or got_t < min_t:
                    reasons.append(f"hp_miss:tier={hp_res.get('tier')}<{case['expected_min_tier']} err={hp_err}")
                review_hits = [r for lvl, r in static_findings if lvl == "review"]
                if static_err or any(lvl == "error" for lvl, _ in static_findings) or not review_hits:
                    reasons.append(f"static_miss:findings={static_findings[:3]} err={static_err}")
                classified = [alert_rules.classify("review", r) for r in review_hits]
                expl = _extract_explanation(hearthprobe, hp_res)
                haystack = _build_combined_haystack(hp_res, static_findings, classified, expl)
                if not any(_family_attributed(ef, haystack) for ef in case.get("expected_families", [fam])):
                    reasons.append(f"family_attribution_lost:{fam}")

                ok = len(reasons) == 0
                moir_cluster_results[case["cluster_id"]].append(ok)
                if ok:
                    moir_var_pass += 1
                else:
                    _rec_fail(cid, cat, title, reasons, {
                        "cluster_id": case["cluster_id"],
                        "mutation_kind": case["mutation_kind"],
                        "hp_tier": hp_res.get("tier"),
                    })

            elif cat == "frla_fuzz":
                fuzz_tot += 1
                total_ms = hp_ms + static_ms
                if total_ms > fuzz_max_ms:
                    fuzz_max_ms = total_ms
                reasons = []
                crashed = hp_err is not None or static_err is not None or any(
                    lvl == "error" and r in (inspection.PROBE_FAILED, inspection.RULES_FAILED)
                    for lvl, r in static_findings
                )
                hung = total_ms > _FUZZ_CEILING_MS
                if crashed:
                    fuzz_crashes += 1
                    reasons.append(f"parser_crash:hp={hp_err} static={static_err} findings={static_findings[:3]}")
                if hung:
                    fuzz_hangs += 1
                    reasons.append(f"latency_ceiling_exceeded:{total_ms:.1f}ms>{_FUZZ_CEILING_MS:.0f}ms")
                if not reasons:
                    fuzz_pass += 1
                else:
                    _rec_fail(cid, cat, title, reasons, {"fuzz_group": case.get("fuzz_group"), "elapsed_ms": round(total_ms, 2)})

        # ---------------------------------------------------------------------
        # PRCF-C: 100% Determinism verification across 4 sampled groups (20 files)
        # ---------------------------------------------------------------------
        prcf_det_pass = 0
        prcf_det_tot = len(det_samples)
        for group_name, items in det_samples.items():
            group_ok = True
            for case, data, prev_hp, prev_static in items:
                hp2 = hearthprobe.scan_bytes(case["filename"], data)
                st2, _, err2 = _scan_static_on_bytes(
                    scanner, tmp_dir, case["id"] + "_det", case["filename"], data, int(case.get("mode", 0o644))
                )
                p1 = {k: v for k, v in prev_hp.items() if k != "elapsed_ms"}
                p2 = {k: v for k, v in hp2.items() if k != "elapsed_ms"}
                if err2 is not None or p1 != p2 or prev_static != st2:
                    group_ok = False
                    _rec_fail(
                        f"PRCF_DET_{group_name}",
                        "prcf_determinism",
                        f"Determinism check failed on {case['id']}",
                        [f"nondeterministic_output_on:{case['id']}"],
                    )
                    break
            if group_ok:
                prcf_det_pass += 1

    # -------------------------------------------------------------------------
    # Metric 2B: Live KVM Guest Real-OS Read-Only Sweep (Excl. ClamAV)
    # -------------------------------------------------------------------------
    os_files = _sample_real_os_files(real_os_limit)
    os_scanned = os_fp = 0
    for fpath in os_files:
        try:
            raw = fpath.read_bytes()
            hp_r = hearthprobe.scan_bytes(fpath, raw)
            with scanner.regular(fpath) as fd:
                st = os.fstat(fd)
                st_findings = scanner.inspect_static(fpath, fd, st)
        except OSError:
            continue
        except Exception as exc:
            os_scanned += 1
            os_fp += 1
            _rec_fail(f"OS_{os_scanned:03d}", "real_os_sweep", str(fpath), [f"exception:{type(exc).__name__}:{exc}"])
            continue
        os_scanned += 1
        hp_hit = bool(hp_r.get("detected"))
        st_hit = any(lvl in ("review", "match") for lvl, _ in st_findings)
        if hp_hit or st_hit:
            os_fp += 1
            _rec_fail(
                f"OS_{os_scanned:03d}",
                "real_os_sweep",
                str(fpath),
                [f"real_os_fp:hp={hp_r.get('tier')} hp_sigs={[s.get('code') for s in (hp_r.get('signals') or ())[:3]]} static={st_findings[:3]}"],
            )

    # -------------------------------------------------------------------------
    # Metric 7: PYRS Cross-Engine Python <-> Rust Parity Merge
    # -------------------------------------------------------------------------
    pyrs_matches = pyrs_total = pyrs_rust_panics = 0
    pyrs_mismatches: list[dict[str, Any]] = []
    if rust_parity_json is not None and rust_parity_json.is_file():
        rdata = json.loads(rust_parity_json.read_text(encoding="utf-8"))
        rust_by_id: dict[str, dict[str, Any]] = rdata.get("results_by_id", {})
        pyrs_rust_panics = int(rdata.get("rust_panics", 0))
        for cid, py_r in sorted(py_shared_results.items()):
            ru_r = rust_by_id.get(cid)
            if ru_r is None:
                continue
            pyrs_total += 1
            if ru_r.get("error"):
                pyrs_mismatches.append({"id": cid, "reason": f"rust_io_or_panic:{ru_r.get('error')}"})
                continue
            py_det = bool(py_r["detected"])
            ru_det = bool(ru_r["detected"])
            py_inc = bool(py_r["incomplete"])
            ru_inc = bool(ru_r["incomplete"])
            cat = py_r["category"]
            if cat in ("prcf_valid_ordinary", "prcf_hostile_coverage"):
                matched = (py_det == ru_det) and (py_inc == ru_inc)
            else:
                matched = (py_det == ru_det)
            if matched:
                pyrs_matches += 1
            else:
                diff = {
                    "id": cid,
                    "source_category": cat,
                    "family": py_r["family"],
                    "filename": py_r["filename"],
                    "py_detected": py_det,
                    "rust_detected": ru_det,
                    "py_tier": py_r["tier"],
                    "rust_tier": f"T{ru_r.get('tier', 0)}",
                    "py_incomplete": py_inc,
                    "rust_incomplete": ru_inc,
                    "py_top": py_r["top_signal"],
                    "rust_top": ru_r.get("top_signal", ""),
                }
                pyrs_mismatches.append(diff)
                _rec_fail(
                    cid,
                    "pyrs_parity",
                    f"Py/Rust parity diff on {py_r['filename']}",
                    [f"py(det={py_det},{py_r['tier']},inc={py_inc}) != rust(det={ru_det},T{ru_r.get('tier',0)},inc={ru_inc})"],
                    diff,
                )

    # -------------------------------------------------------------------------
    # Aggregate all KPIs (exact spec formulas)
    # -------------------------------------------------------------------------
    detection_recall_pct = round(100.0 * dtr_pass / dtr_tot, 2) if dtr_tot else 0.0
    benign_twin_fpr_pct = round(100.0 * twin_fp / twin_tot, 2) if twin_tot else 0.0
    real_os_fpr_pct = round(100.0 * os_fp / os_scanned, 2) if os_scanned else 0.0
    dcfi_context_pct = round(100.0 * dcfi_pass / dcfi_tot, 2) if dcfi_tot else 0.0

    prcf_pass = prcf_valid_pass + prcf_cov_pass + prcf_det_pass
    prcf_tot = prcf_valid_tot + prcf_cov_tot + prcf_det_tot
    prcf_reliability_pct = round(100.0 * prcf_pass / prcf_tot, 2) if prcf_tot else 0.0

    moir_clusters_tot = len(moir_cluster_results)
    moir_clusters_pass = sum(1 for res_l in moir_cluster_results.values() if res_l and all(res_l))
    moir_invariance_pct = round(100.0 * moir_clusters_pass / moir_clusters_tot, 2) if moir_clusters_tot else 0.0

    frla_resilience_pct = round(100.0 * fuzz_pass / fuzz_tot, 2) if fuzz_tot else 0.0
    scan_p50_ms = _percentile(std_static_latencies_ms, 50.0)
    scan_p95_ms = _percentile(std_static_latencies_ms, 95.0)
    scan_p99_ms = _percentile(std_static_latencies_ms, 99.0)
    hp_p99_ms = _percentile(std_hp_latencies_ms, 99.0)

    pyrs_parity_pct = round(100.0 * pyrs_matches / pyrs_total, 2) if pyrs_total else 0.0

    overall_v5_score_pct = round(
        (
            detection_recall_pct
            + (100.0 - benign_twin_fpr_pct)
            + (100.0 - real_os_fpr_pct)
            + dcfi_context_pct
            + prcf_reliability_pct
            + moir_invariance_pct
            + frla_resilience_pct
            + pyrs_parity_pct
        )
        / 8.0,
        2,
    )

    summary = {
        "detection_recall_pct": detection_recall_pct,
        "benign_twin_fpr_pct": benign_twin_fpr_pct,
        "real_os_fpr_pct": real_os_fpr_pct,
        "dcfi_context_pct": dcfi_context_pct,
        "prcf_reliability_pct": prcf_reliability_pct,
        "moir_invariance_pct": moir_invariance_pct,
        "frla_resilience_pct": frla_resilience_pct,
        "scan_p99_ms": scan_p99_ms,
        "pyrs_parity_pct": pyrs_parity_pct,
        "overall_v5_score_pct": overall_v5_score_pct,
    }

    categories_out = {
        "ind01_dtr_threats": {
            "score_pct": detection_recall_pct,
            "passed": dtr_pass,
            "total": dtr_tot,
            "notes": f"hearthprobe={dtr_hp_pass}/{dtr_tot}, inspect_static={dtr_static_pass}/{dtr_tot}",
            "by_family": {k: {"passed": v[0], "total": v[1]} for k, v in sorted(dtr_by_family.items())},
        },
        "ind02a_benign_twins": {
            "score_pct": round(100.0 - benign_twin_fpr_pct, 2),
            "fpr_pct": benign_twin_fpr_pct,
            "passed": twin_tot - twin_fp,
            "total": twin_tot,
            "notes": f"fp={twin_fp}/{twin_tot} (hp_fp={twin_hp_fp}, static_fp={twin_static_fp})",
            "fp_by_family": {k: {"fp": v[0], "total": v[1]} for k, v in sorted(twin_by_family.items())},
        },
        "ind02b_real_os_sweep": {
            "score_pct": round(100.0 - real_os_fpr_pct, 2),
            "fpr_pct": real_os_fpr_pct,
            "passed": os_scanned - os_fp,
            "total": os_scanned,
            "notes": f"os_fp={os_fp}/{os_scanned} (excl. ClamAV)",
        },
        "ind03_dcfi_context": {
            "score_pct": dcfi_context_pct,
            "passed": dcfi_pass,
            "total": dcfi_tot,
            "notes": ", ".join(f"{k}={v[0]}/{v[1]}" for k, v in sorted(dcfi_by_inv.items())),
            "by_invariant": {k: {"passed": v[0], "total": v[1]} for k, v in sorted(dcfi_by_inv.items())},
        },
        "ind04_prcf_reliability": {
            "score_pct": prcf_reliability_pct,
            "passed": prcf_pass,
            "total": prcf_tot,
            "notes": f"valid_ordinary={prcf_valid_pass}/{prcf_valid_tot}, hostile_cov={prcf_cov_pass}/{prcf_cov_tot}, det={prcf_det_pass}/{prcf_det_tot}",
        },
        "ind05_moir_metamorphic": {
            "score_pct": moir_invariance_pct,
            "passed": moir_clusters_pass,
            "total": moir_clusters_tot,
            "notes": f"clusters={moir_clusters_pass}/{moir_clusters_tot}, variants={moir_var_pass}/{moir_var_tot}",
        },
        "ind06_frla_resilience_latency": {
            "score_pct": frla_resilience_pct,
            "passed": fuzz_pass,
            "total": fuzz_tot,
            "notes": (
                f"fuzz={fuzz_pass}/{fuzz_tot} (crash={fuzz_crashes}, hang={fuzz_hangs}, max={fuzz_max_ms:.1f}ms); "
                f"static p50={scan_p50_ms}ms p95={scan_p95_ms}ms p99={scan_p99_ms}ms (hp_p99={hp_p99_ms}ms)"
            ),
        },
        "ind07_pyrs_parity": {
            "score_pct": pyrs_parity_pct,
            "passed": pyrs_matches,
            "total": pyrs_total,
            "notes": (
                f"matches={pyrs_matches}/{pyrs_total}, rust_panics={pyrs_rust_panics}"
                if pyrs_total
                else "not_measured (pass --rust-parity-json)"
            ),
        },
    }

    return {
        "cycle_id": cycle_id,
        "description": description or "HearthAV Custom Scanner v5 defense & explanation benchmark (excl. ClamAV)",
        "clamav_excluded": True,
        "corpus_path": str(corpus_path),
        "corpus_sha256": corpus_doc.get("corpus_sha256", ""),
        "cases_evaluated": len(cases),
        "vm_kernel": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "elapsed_s": round(time.perf_counter() - t_start, 3),
        "summary": summary,
        "categories": categories_out,
        "details": {
            "latency_ms": {
                "static_p50_ms": scan_p50_ms,
                "static_p95_ms": scan_p95_ms,
                "static_p99_ms": scan_p99_ms,
                "static_max_ms": round(max(std_static_latencies_ms, default=0.0), 3),
                "hearthprobe_p99_ms": hp_p99_ms,
                "fuzz_max_ms": round(fuzz_max_ms, 3),
            },
            "pyrs_mismatches_count": len(pyrs_mismatches),
            "pyrs_mismatches_sample": pyrs_mismatches[:40],
            "py_shared_results": py_shared_results,
        },
        "failing_cases_capped_at": max_failures,
        "failing_cases": failing_cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="HearthAV Custom Scanner v5 Benchmark Runner (Excl. ClamAV).")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Path to scanner_v5_corpus.json.")
    parser.add_argument("--real-os-limit", type=int, default=200, help="Number of real OS files to sweep (0 to skip).")
    parser.add_argument("--rust-parity-json", type=Path, default=None, help="Optional Rust parity JSON to merge PYRS.")
    parser.add_argument("--max-failures", type=int, default=500, help="Cap failing_cases diagnostic list.")
    parser.add_argument("--cycle-id", default="S3_C0_BASELINE", help="Cycle ID (e.g., S3_C0_BASELINE).")
    parser.add_argument("--description", default="", help="Human-readable run description.")
    parser.add_argument("--hearthav-src", type=Path, default=None, help="Override HearthAV/src path.")
    parser.add_argument("--output", type=Path, default=None, help="Write JSON report to this path.")
    parser.add_argument("--json", action="store_true", help="Print full JSON report to stdout.")
    args = parser.parse_args()

    report = run_scanner_v5_benchmark(
        args.corpus,
        real_os_limit=args.real_os_limit,
        rust_parity_json=args.rust_parity_json,
        max_failures=args.max_failures,
        cycle_id=args.cycle_id,
        description=args.description,
        hearthav_src=args.hearthav_src,
    )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        s = report["summary"]
        print(
            f"=== HearthAV Custom Scanner v5 Benchmark [{report['cycle_id']}] "
            f"(corpus={report['cases_evaluated']}, kernel={report['vm_kernel']}, {report['elapsed_s']}s, EXCL. CLAMAV) ==="
        )
        print(f"  Overall v5 Composite     : {s['overall_v5_score_pct']:6.2f}%")
        print(f"  1. Threat Recall (DTR)   : {s['detection_recall_pct']:6.2f}%")
        print(f"  2a. Benign-Twin FPR      : {s['benign_twin_fpr_pct']:6.2f}%")
        print(f"  2b. Real-OS Sweep FPR    : {s['real_os_fpr_pct']:6.2f}%")
        print(f"  3. Context Fidelity DCFI : {s['dcfi_context_pct']:6.2f}%")
        print(f"  4. Pipeline Rel. PRCF    : {s['prcf_reliability_pct']:6.2f}%")
        print(f"  5. Metamorphic MOIR      : {s['moir_invariance_pct']:6.2f}%")
        print(f"  6. Fuzz Resil. FRLA      : {s['frla_resilience_pct']:6.2f}%  | Static p99: {s['scan_p99_ms']:6.2f} ms")
        print(f"  7. Py<->Rust Parity PYRS : {s['pyrs_parity_pct']:6.2f}%")
        print("  Per-Indicator Breakdown:")
        for cat, cinfo in report["categories"].items():
            print(f"    {cat:<30} {cinfo['score_pct']:6.2f}% ({cinfo['passed']:>3}/{cinfo['total']:<3})  {cinfo['notes']}")
        if args.output:
            print(f"  Report saved to: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
