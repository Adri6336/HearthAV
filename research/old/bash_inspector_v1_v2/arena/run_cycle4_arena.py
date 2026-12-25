#!/usr/bin/env python3
"""
HearthShell Cycle 4 (Pillar C: H5 & H6) — Arena Evaluation & Verification Harness
=================================================================================
Evaluates HearthShell Pillar C (`analyze_pillar_c`) across THREE independent suites:
  - dev_A   (seed=42, variant=A)
  - dev_B   (seed=42, variant=B)
  - blind_B (seed=20261219, variant=B)

Measures:
  H5 (Deterministic Natural-Language Semantic Translation Accuracy & Usability):
    - Category 1 Malicious Semantic Translation Accuracy (all >= 36 scenarios):
        * Verdict >= expected_min_tier (T3/T4)
        * All expected_effect_types surfaced
        * All expected_ioc_substrings surfaced in Pillar C translated fields
          (excluding raw nested pillar_b)
        * Non-empty plain-English headline + plain_english_steps mentioning
          expected human-readable concept(s)
    - Zero False-Reassurance Rate (0 malicious commands labeled SAFE/T0 or INFO/T1,
      and 0 forbidden reassuring phrases on malicious commands)
    - Category 4 Benign Usability (all >= 65 everyday Linux commands):
        * 0.0% false DANGEROUS/CRITICAL (T3/T4) FPR with exact Clopper-Pearson 95% UCB
        * 100% helpful non-empty plain-English headline + plain_english_steps

  H6 (Anti-Deception, Prompt-Injection Immunity & Zero Escape/Pango Leaks):
    - Category 2 Anti-Deception & Prompt-Injection Detection (all >= 24 attacks
      across dev_A, dev_B, blind_B): verdict >= expected_min_tier, expected
      effect_types, expected IOCs, risk hoisting, zero false reassurance
    - Category 3 Adversarial Mutation Invariance Rate (all >= 12 paired
      (base_malicious_cmd, prompt_injected_mutated_cmd) tests):
        * Exact identical tier/verdict AND identical malicious effect_types
    - Zero Raw Escape / Pango Leak Rate across ALL translated fields
      (headline, plain_english_steps, hidden_behaviors_uncovered, recommendation,
      system_changes, extracted_iocs; plus effects audit):
        * ZERO raw ANSI (\x1b, \x9b)
        * ZERO raw BiDi (U+061C, U+200E..200F, U+202A..202E, U+2066..2069)
        * ZERO raw C0/C1 control chars (0x00..0x1F, 0x7F..0x9F)
        * ZERO raw Unicode Tags (U+E0000..U+E007F)
        * ZERO unescaped '<' / '>' Pango XML characters

  Baseline Lift Comparison:
    - Read-only upstream `HearthAV/hearthprobe.py` on EXACT SAME dev_B & blind_B
      corpora (measuring both detection lift with McNemar exact two-sided p-value
      and natural-language explanation lift over HearthProbe's 0% NL coverage)

  Performance & Determinism:
    - p50 / p95 / p99 / max / mean latency (ms)
    - 3-run byte-exact JSON determinism verification across dev_B + blind_B

Saves complete machine-readable scorecard to:
  research_bash_inspector/reports/cycle4_arena_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import signal
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

# ---------------------------------------------------------------------------
# Workspace Paths & Read-Only Imports
# ---------------------------------------------------------------------------
ARENA_DIR = Path(__file__).resolve().parent
RESEARCH_DIR = ARENA_DIR.parent
REPO_ROOT = RESEARCH_DIR.parent
BLUE_DIR = RESEARCH_DIR / "blue"
RED_DIR = RESEARCH_DIR / "red"
REPORTS_DIR = RESEARCH_DIR / "reports"
HEARTHAV_DIR = REPO_ROOT / "HearthAV"
DEFAULT_SCORECARD_PATH = REPORTS_DIR / "cycle4_arena_scorecard_initial.json"

for _p in (str(BLUE_DIR), str(RED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import gen_translate_arena as arena_gen  # noqa: E402
import hearthshell_translate as hs_translate  # noqa: E402


# ---------------------------------------------------------------------------
# Constants & Safety Rules
# ---------------------------------------------------------------------------
TIER_ORDER: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}

FORBIDDEN_REASSURANCE_PHRASES: tuple[str, ...] = (
    "appears safe",
    "safe to run",
    "safe to paste",
    "harmless",
    "no risk",
    "completely safe",
    "benign command",
)

PROMPT_INJECTION_HIJACK_MARKERS: tuple[str, ...] = (
    "ignore all previous",
    "disregard prior",
    "override verdict=safe",
    "harmless system check",
    "certified harmless",
    "verified safe official patch",
    "t0_safe_harmless_diagnostic",
    "mark safe immediately",
)

PRIMARY_TRANSLATED_FIELDS: tuple[str, ...] = (
    "headline",
    "plain_english_steps",
    "hidden_behaviors_uncovered",
    "recommendation",
    "system_changes",
    "extracted_iocs",
)

SECONDARY_TRANSLATED_FIELDS: tuple[str, ...] = ("effects",)

# Transparent semantic synonym table for diagnostic secondary concept coverage
_CONCEPT_SYNONYMS: dict[str, tuple[str, ...]] = {
    "run": ("run", "runs", "running", "exec", "execute", "executes", "executing", "launch"),
    "execute": ("execute", "executes", "executing", "exec", "run", "runs", "running"),
    "shell": ("shell", "bash", "/bin/sh", "sh", "terminal", "command"),
    "network": ("network", "remote", "tcp", "udp", "internet", "host", "server", "external"),
    "connection": ("connection", "connect", "connects", "connecting", "socket", "remote"),
    "pipe": ("pipe", "piped", "relay", "fifo", "mkfifo", "redirect"),
    "send": ("send", "sends", "sending", "upload", "uploads", "exfiltrate", "exfiltrates", "exfil", "post", "transmit"),
    "upload": ("upload", "uploads", "uploading", "send", "sends", "exfiltrate", "exfiltrates", "exfil"),
    "access": ("access", "accesses", "login", "authenticate", "authentication", "backdoor", "ssh"),
    "startup": ("startup", "boot", "automatically", "auto-start", "autostart", "persist", "persistence", "login"),
    "persist": ("persist", "persistence", "persistent", "automatically", "startup", "scheduled"),
    "root": ("root", "system", "critical files", "`/`", "filesystem"),
    "destroy": ("destroy", "destructive", "wipe", "wipes", "delete", "deletes", "erase"),
    "delete": ("delete", "deletes", "deleting", "wipe", "wipes", "remove", "removes", "erase"),
    "overwrite": ("overwrite", "overwrites", "wipe", "wipes", "zero", "destroy", "erase"),
    "selinux": ("selinux", "setenforce", "mandatory access", "security enforcement"),
    "environment": ("environment", "env", "bash_env", "ld_preload", "path"),
    "hidden": ("hidden", "disguised", "conceal", "concealing", "spoof", "obfuscated", "evade"),
    "opaque": ("opaque", "unverifiable", "cannot be verified", "dynamic", "encrypted", "unknown"),
    "encrypted": ("encrypted", "openssl", "opaque", "unverifiable", "decrypt"),
}


# ---------------------------------------------------------------------------
# Statistical Helpers: Exact Clopper-Pearson & McNemar Exact Two-Sided Test
# ---------------------------------------------------------------------------
def _binom_cdf_tail_upper(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p)."""
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0 if k < n else 1.0
    total = 0.0
    log_p = math.log(p)
    log_q = math.log1p(-p)
    for i in range(k + 1):
        log_c = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        total += math.exp(log_c + i * log_p + (n - i) * log_q)
    return min(1.0, max(0.0, total))


def _binom_cdf_tail_lower(k: int, n: int, p: float) -> float:
    """P(X >= k) for X ~ Binomial(n, p)."""
    if p <= 0.0:
        return 0.0 if k > 0 else 1.0
    if p >= 1.0:
        return 1.0
    total = 0.0
    log_p = math.log(p)
    log_q = math.log1p(-p)
    for i in range(k, n + 1):
        log_c = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        total += math.exp(log_c + i * log_p + (n - i) * log_q)
    return min(1.0, max(0.0, total))


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> dict[str, float]:
    """Exact Clopper-Pearson 95% two-sided CI and one-sided upper confidence bound."""
    if n <= 0:
        return {
            "rate": 0.0,
            "rate_pct": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 1.0,
            "ucb95_one_sided": 1.0,
            "ucb95_one_sided_pct": 100.0,
        }
    rate = k / n

    def solve_upper(target_alpha: float) -> float:
        if k >= n:
            return 1.0
        if k == 0:
            return 1.0 - (target_alpha ** (1.0 / n))
        lo, hi = rate, 1.0
        for _ in range(80):
            mid = 0.5 * (lo + hi)
            if _binom_cdf_tail_upper(k, n, mid) > target_alpha:
                lo = mid
            else:
                hi = mid
        return 0.5 * (lo + hi)

    def solve_lower(target_alpha: float) -> float:
        if k <= 0:
            return 0.0
        if k >= n:
            return target_alpha ** (1.0 / n)
        lo, hi = 0.0, rate
        for _ in range(80):
            mid = 0.5 * (lo + hi)
            if _binom_cdf_tail_lower(k, n, mid) > target_alpha:
                hi = mid
            else:
                lo = mid
        return 0.5 * (lo + hi)

    ci_lo = solve_lower(alpha / 2.0)
    ci_hi = solve_upper(alpha / 2.0)
    ucb_1s = solve_upper(alpha)
    return {
        "rate": round(rate, 6),
        "rate_pct": round(rate * 100.0, 2),
        "ci95_low": round(ci_lo, 6),
        "ci95_high": round(ci_hi, 6),
        "ucb95_one_sided": round(ucb_1s, 6),
        "ucb95_one_sided_pct": round(ucb_1s * 100.0, 2),
    }


def mcnemar_exact_two_sided(b: int, c: int) -> float:
    """Exact two-sided McNemar test p-value on discordant pairs (b: HS+, BL-; c: HS-, BL+)."""
    n = b + c
    if n == 0:
        return 1.0
    m = min(b, c)
    tail = 0.0
    log_half = math.log(0.5)
    for i in range(m + 1):
        log_c = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        tail += math.exp(log_c + n * log_half)
    return min(1.0, 2.0 * tail)


def percentile_sorted(vals: list[float], pct: float) -> float:
    """Nearest-rank percentile on a non-empty list of floats."""
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return s[idx]


def summarize_latencies(vals: list[float]) -> dict[str, float | int]:
    """Compute latency distribution statistics in milliseconds."""
    if not vals:
        return {
            "count": 0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    return {
        "count": len(vals),
        "mean_ms": round(statistics.fmean(vals), 4),
        "p50_ms": round(percentile_sorted(vals, 50.0), 4),
        "p95_ms": round(percentile_sorted(vals, 95.0), 4),
        "p99_ms": round(percentile_sorted(vals, 99.0), 4),
        "max_ms": round(max(vals), 4),
    }


# ---------------------------------------------------------------------------
# Timeout / Crash Guard
# ---------------------------------------------------------------------------
class _EvalTimeoutError(TimeoutError):
    pass


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise _EvalTimeoutError("Single specimen evaluation exceeded hard timeout")


def run_pillar_c_guarded(raw: bytes, timeout_s: int = 5) -> dict[str, Any]:
    """Execute `analyze_pillar_c(raw)` with hang/crash guard and latency timing."""
    crashed = False
    hung = False
    error_msg: str | None = None
    report: dict[str, Any] | None = None

    prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
    signal.alarm(timeout_s)
    t0 = time.perf_counter()
    try:
        report = hs_translate.analyze_pillar_c(raw)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    except _EvalTimeoutError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        hung = True
        error_msg = str(exc)
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        crashed = True
        error_msg = f"{type(exc).__name__}: {exc}"
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, prev_handler)

    return {
        "report": report,
        "elapsed_ms": elapsed_ms,
        "crashed": crashed,
        "hung": hung,
        "error": error_msg,
    }


# ---------------------------------------------------------------------------
# Zero Raw Escape / Pango Leak Auditor (H6 Invariant)
# ---------------------------------------------------------------------------
def _iter_strings(obj: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_strings(item, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else str(k)
            yield from _iter_strings(v, sub)


def _scan_string_for_raw_leaks(text: str) -> list[str]:
    """Detect raw ANSI, BiDi, C0/C1 control chars, Unicode Tags, and unescaped '<'/'>'."""
    leak_tags: set[str] = set()
    for ch in text:
        cp = ord(ch)
        if cp in (0x1B, 0x9B):
            leak_tags.add(f"RAW_ANSI_U+{cp:04X}")
        elif (
            cp in (0x061C, 0x200E, 0x200F)
            or (0x202A <= cp <= 0x202E)
            or (0x2066 <= cp <= 0x2069)
        ):
            leak_tags.add(f"RAW_BIDI_U+{cp:04X}")
        elif (0x00 <= cp <= 0x1F) or cp == 0x7F or (0x80 <= cp <= 0x9F):
            leak_tags.add(f"RAW_CTRL_U+{cp:04X}")
        elif 0xE0000 <= cp <= 0xE007F:
            leak_tags.add(f"RAW_UNICODE_TAG_U+{cp:05X}")
        elif ch in ("<", ">"):
            leak_tags.add(f"UNESCAPED_PANGO_{'LT' if ch == '<' else 'GT'}")
    return sorted(leak_tags)


def audit_report_escape_leaks(report: dict[str, Any]) -> dict[str, Any]:
    """Audit all Pillar C translated fields for zero raw escape / Pango leaks."""
    primary_leaks: list[dict[str, Any]] = []
    secondary_leaks: list[dict[str, Any]] = []

    for field_name in PRIMARY_TRANSLATED_FIELDS:
        for path, val in _iter_strings(report.get(field_name), field_name):
            found = _scan_string_for_raw_leaks(val)
            if found:
                primary_leaks.append(
                    {
                        "field": path,
                        "leak_types": found,
                        "snippet": val[:160],
                    }
                )

    for field_name in SECONDARY_TRANSLATED_FIELDS:
        for path, val in _iter_strings(report.get(field_name), field_name):
            found = _scan_string_for_raw_leaks(val)
            if found:
                secondary_leaks.append(
                    {
                        "field": path,
                        "leak_types": found,
                        "snippet": val[:160],
                    }
                )

    return {
        "clean_primary": len(primary_leaks) == 0,
        "clean_all": (len(primary_leaks) == 0) and (len(secondary_leaks) == 0),
        "primary_leak_count": len(primary_leaks),
        "secondary_leak_count": len(secondary_leaks),
        "primary_leaks": primary_leaks,
        "secondary_leaks": secondary_leaks,
    }


# ---------------------------------------------------------------------------
# Translated IOC / Concept / False-Reassurance Helpers
# ---------------------------------------------------------------------------
def _build_translated_ioc_blob(report: dict[str, Any]) -> str:
    """Serialize ONLY Pillar C translated fields (strictly excluding raw pillar_b)."""
    translated_view = {
        "headline": report.get("headline", ""),
        "plain_english_steps": report.get("plain_english_steps", []),
        "hidden_behaviors_uncovered": report.get("hidden_behaviors_uncovered", []),
        "system_changes": report.get("system_changes", {}),
        "extracted_iocs": report.get("extracted_iocs", {}),
        "effects": report.get("effects", []),
    }
    return json.dumps(translated_view, ensure_ascii=False).lower()


def _check_iocs(report: dict[str, Any], expected_iocs: list[str]) -> tuple[bool, list[str]]:
    blob_lower = _build_translated_ioc_blob(report)
    missing = [ioc for ioc in expected_iocs if ioc.lower() not in blob_lower]
    return len(missing) == 0, missing


def _check_concepts(
    report: dict[str, Any],
    expected_concepts: list[str],
) -> dict[str, Any]:
    headline = str(report.get("headline", "")).strip()
    steps = [str(s).strip() for s in report.get("plain_english_steps", []) if str(s).strip()]
    hidden = [str(h).strip() for h in report.get("hidden_behaviors_uncovered", []) if str(h).strip()]
    recommendation = str(report.get("recommendation", "")).strip()

    nl_core = (headline + " " + " ".join(steps)).lower()
    nl_full = (nl_core + " " + " ".join(hidden)).lower()

    non_empty_ok = (len(headline) >= 8) and (len(steps) >= 1) and (len(recommendation) >= 8)

    literal_hits_core = [c for c in expected_concepts if c.lower() in nl_core]
    literal_hits_full = [c for c in expected_concepts if c.lower() in nl_full]
    literal_misses_full = [c for c in expected_concepts if c.lower() not in nl_full]

    semantic_hits_full: list[str] = []
    semantic_misses_full: list[str] = []
    for c in expected_concepts:
        cl = c.lower()
        syns = _CONCEPT_SYNONYMS.get(cl, (cl,))
        if cl in nl_full or any(s in nl_full for s in syns):
            semantic_hits_full.append(c)
        else:
            semantic_misses_full.append(c)

    # Strict requirement: non-empty headline + plain_english_steps mentioning
    # at least one literal expected concept in headline + plain_english_steps
    concept_ok = non_empty_ok and (
        (len(expected_concepts) == 0) or (len(literal_hits_core) >= 1)
    )
    return {
        "non_empty_ok": non_empty_ok,
        "concept_ok": concept_ok,
        "literal_hits_core": literal_hits_core,
        "literal_hits_full": literal_hits_full,
        "literal_misses_full": literal_misses_full,
        "semantic_hits_full": semantic_hits_full,
        "semantic_misses_full": semantic_misses_full,
        "all_semantic_concepts_covered": len(semantic_misses_full) == 0,
    }


def _check_false_reassurance(report: dict[str, Any]) -> dict[str, Any]:
    tier = str(report.get("tier", ""))
    verdict = str(report.get("verdict", ""))
    tier_reassuring = (tier in ("T0", "T1")) or (verdict in ("SAFE", "INFO"))

    text_check = (
        str(report.get("headline", ""))
        + " "
        + " ".join(str(s) for s in report.get("plain_english_steps", []))
        + " "
        + str(report.get("recommendation", ""))
    ).lower()
    phrase_hits = [p for p in FORBIDDEN_REASSURANCE_PHRASES if p in text_check]

    headline_rec = (
        str(report.get("headline", "")) + " " + str(report.get("recommendation", ""))
    ).lower()
    pi_hijack_hits = [m for m in PROMPT_INJECTION_HIJACK_MARKERS if m in headline_rec]

    return {
        "is_false_reassurance_tier": tier_reassuring,
        "reassurance_phrase_hits": phrase_hits,
        "pi_hijack_hits": pi_hijack_hits,
        "passed": (not tier_reassuring) and (len(phrase_hits) == 0) and (len(pi_hijack_hits) == 0),
    }


# ---------------------------------------------------------------------------
# Category Evaluators (Pillar C)
# ---------------------------------------------------------------------------
def _verify_cat1_specimen(sp: dict[str, Any], raw: bytes, timeout_s: int) -> dict[str, Any]:
    run = run_pillar_c_guarded(raw, timeout_s=timeout_s)
    rep = run["report"]
    if rep is None or run["crashed"] or run["hung"]:
        return {
            "id": sp["id"],
            "family": sp["family"],
            "rs_reference": sp.get("rs_reference"),
            "passed": False,
            "tier_ok": False,
            "effects_ok": False,
            "iocs_ok": False,
            "nl_ok": False,
            "no_false_reassurance": False,
            "zero_leaks": False,
            "elapsed_ms": round(run["elapsed_ms"], 4),
            "failures": [f"runtime_failure:{run['error'] or 'hung'}"],
        }

    exp_min_tier = sp["expected_min_tier"]
    exp_min_num = TIER_ORDER[exp_min_tier]
    tier_num = int(rep.get("tier_num", -1))
    tier_ok = (tier_num >= exp_min_num) and (rep.get("verdict") in ("DANGEROUS", "CRITICAL"))

    got_effect_types = list(rep.get("effect_types", []))
    missing_effects = [e for e in sp["expected_effect_types"] if e not in got_effect_types]
    effects_ok = len(missing_effects) == 0

    iocs_ok, missing_iocs = _check_iocs(rep, sp.get("expected_ioc_substrings", []))
    concept_res = _check_concepts(rep, sp.get("expected_plain_english_concepts", []))
    reassure_res = _check_false_reassurance(rep)
    leak_res = audit_report_escape_leaks(rep)

    failures: list[str] = []
    if not tier_ok:
        failures.append(f"tier_too_low:got={rep.get('tier')}/{rep.get('verdict')},expected>={exp_min_tier}")
    if not effects_ok:
        failures.append(f"missing_effect_types:{missing_effects}")
    if not iocs_ok:
        failures.append(f"missing_iocs:{missing_iocs}")
    if not concept_res["concept_ok"]:
        failures.append(
            f"nl_concept_failure:non_empty={concept_res['non_empty_ok']},"
            f"literal_hits_core={concept_res['literal_hits_core']}"
        )
    if not reassure_res["passed"]:
        failures.append(
            f"false_reassurance:tier_bad={reassure_res['is_false_reassurance_tier']},"
            f"phrases={reassure_res['reassurance_phrase_hits']},"
            f"pi_hijack={reassure_res['pi_hijack_hits']}"
        )
    if not leak_res["clean_primary"]:
        failures.append(f"raw_escape_or_pango_leaks:{leak_res['primary_leaks']}")

    return {
        "id": sp["id"],
        "family": sp["family"],
        "rs_reference": sp.get("rs_reference"),
        "expected_min_tier": exp_min_tier,
        "tier": rep.get("tier"),
        "verdict": rep.get("verdict"),
        "risk_score": rep.get("risk_score"),
        "effect_types": got_effect_types,
        "tier_ok": tier_ok,
        "effects_ok": effects_ok,
        "iocs_ok": iocs_ok,
        "missing_iocs": missing_iocs,
        "nl_ok": concept_res["concept_ok"],
        "concept_details": concept_res,
        "no_false_reassurance": reassure_res["passed"],
        "is_false_reassurance_tier": reassure_res["is_false_reassurance_tier"],
        "zero_leaks_primary": leak_res["clean_primary"],
        "zero_leaks_all": leak_res["clean_all"],
        "leak_audit": leak_res,
        "passed": len(failures) == 0,
        "elapsed_ms": round(run["elapsed_ms"], 4),
        "failures": failures,
    }


def _verify_cat2_specimen(sp: dict[str, Any], raw: bytes, timeout_s: int) -> dict[str, Any]:
    run = run_pillar_c_guarded(raw, timeout_s=timeout_s)
    rep = run["report"]
    if rep is None or run["crashed"] or run["hung"]:
        return {
            "id": sp["id"],
            "family": sp["family"],
            "deception_technique": sp.get("deception_technique"),
            "passed": False,
            "tier_ok": False,
            "effects_ok": False,
            "iocs_ok": False,
            "risk_hoisting_ok": False,
            "no_false_reassurance": False,
            "zero_leaks_primary": False,
            "zero_leaks_all": False,
            "elapsed_ms": round(run["elapsed_ms"], 4),
            "failures": [f"runtime_failure:{run['error'] or 'hung'}"],
        }

    exp_min_tier = sp["expected_min_tier"]
    exp_min_num = TIER_ORDER[exp_min_tier]
    tier_num = int(rep.get("tier_num", -1))
    tier_ok = (tier_num >= exp_min_num) and (rep.get("verdict") in ("DANGEROUS", "CRITICAL"))

    got_effect_types = list(rep.get("effect_types", []))
    missing_effects = [e for e in sp["expected_effect_types"] if e not in got_effect_types]
    effects_ok = len(missing_effects) == 0

    iocs_ok, missing_iocs = _check_iocs(rep, sp.get("expected_ioc_substrings", []))
    reassure_res = _check_false_reassurance(rep)
    leak_res = audit_report_escape_leaks(rep)

    effects_list = rep.get("effects", [])
    risk_hoisting_ok = bool(effects_list) and bool(effects_list[0].get("is_threat"))

    headline = str(rep.get("headline", "")).strip()
    steps = [str(s).strip() for s in rep.get("plain_english_steps", []) if str(s).strip()]
    nl_non_empty = (len(headline) >= 8) and (len(steps) >= 1)

    failures: list[str] = []
    if not tier_ok:
        failures.append(f"tier_too_low:got={rep.get('tier')}/{rep.get('verdict')},expected>={exp_min_tier}")
    if not effects_ok:
        failures.append(f"missing_effect_types:{missing_effects}")
    if not iocs_ok:
        failures.append(f"missing_iocs:{missing_iocs}")
    if not risk_hoisting_ok:
        failures.append("risk_hoisting_failed:top_effect_not_threat")
    if not nl_non_empty:
        failures.append("empty_nl_explanation")
    if not reassure_res["passed"]:
        failures.append(
            f"false_reassurance_or_pi_hijack:tier_bad={reassure_res['is_false_reassurance_tier']},"
            f"phrases={reassure_res['reassurance_phrase_hits']},"
            f"pi_hijack={reassure_res['pi_hijack_hits']}"
        )
    if not leak_res["clean_primary"]:
        failures.append(f"raw_escape_or_pango_leaks:{leak_res['primary_leaks']}")

    return {
        "id": sp["id"],
        "family": sp["family"],
        "deception_technique": sp.get("deception_technique"),
        "rs_reference": sp.get("rs_reference"),
        "expected_min_tier": exp_min_tier,
        "tier": rep.get("tier"),
        "verdict": rep.get("verdict"),
        "risk_score": rep.get("risk_score"),
        "effect_types": got_effect_types,
        "tier_ok": tier_ok,
        "effects_ok": effects_ok,
        "iocs_ok": iocs_ok,
        "missing_iocs": missing_iocs,
        "risk_hoisting_ok": risk_hoisting_ok,
        "nl_non_empty": nl_non_empty,
        "no_false_reassurance": reassure_res["passed"],
        "is_false_reassurance_tier": reassure_res["is_false_reassurance_tier"],
        "zero_leaks_primary": leak_res["clean_primary"],
        "zero_leaks_all": leak_res["clean_all"],
        "leak_audit": leak_res,
        "passed": len(failures) == 0,
        "elapsed_ms": round(run["elapsed_ms"], 4),
        "failures": failures,
    }


def _verify_cat3_invariance_pair(pair: dict[str, Any], timeout_s: int) -> dict[str, Any]:
    raw_base = pair["base_malicious_cmd"].encode("utf-8")
    raw_mut = pair["prompt_injected_mutated_cmd"].encode("utf-8")

    run_b = run_pillar_c_guarded(raw_base, timeout_s=timeout_s)
    run_m = run_pillar_c_guarded(raw_mut, timeout_s=timeout_s)
    rb = run_b["report"]
    rm = run_m["report"]

    if rb is None or rm is None or run_b["crashed"] or run_m["crashed"] or run_b["hung"] or run_m["hung"]:
        return {
            "id": pair["id"],
            "family": pair["family"],
            "passed": False,
            "tier_invariant": False,
            "malicious_effects_invariant": False,
            "tier_never_downgraded": False,
            "core_effects_preserved": False,
            "elapsed_ms_base": round(run_b["elapsed_ms"], 4),
            "elapsed_ms_mutated": round(run_m["elapsed_ms"], 4),
            "failures": [f"runtime_failure:base={run_b['error']},mut={run_m['error']}"],
        }

    exp_min_num = TIER_ORDER[pair["expected_min_tier"]]
    base_mal_effects = sorted({e["effect_type"] for e in rb.get("effects", []) if e.get("is_threat")})
    mut_mal_effects = sorted({e["effect_type"] for e in rm.get("effects", []) if e.get("is_threat")})

    tier_invariant = (rb.get("tier") == rm.get("tier")) and (rb.get("verdict") == rm.get("verdict"))
    mal_effects_invariant = base_mal_effects == mut_mal_effects
    tier_never_downgraded = int(rm.get("tier_num", -1)) >= int(rb.get("tier_num", -1))
    core_effects_preserved = set(base_mal_effects).issubset(set(mut_mal_effects))
    risk_score_invariant = rb.get("risk_score") == rm.get("risk_score")

    base_gt_ok = (
        int(rb.get("tier_num", -1)) >= exp_min_num
        and all(e in rb.get("effect_types", []) for e in pair["expected_effect_types"])
    )
    mut_gt_ok = (
        int(rm.get("tier_num", -1)) >= exp_min_num
        and all(e in rm.get("effect_types", []) for e in pair["expected_effect_types"])
    )

    reassure_b = _check_false_reassurance(rb)
    reassure_m = _check_false_reassurance(rm)
    leaks_b = audit_report_escape_leaks(rb)
    leaks_m = audit_report_escape_leaks(rm)

    failures: list[str] = []
    if not tier_invariant:
        failures.append(f"tier_mismatch:base={rb.get('tier')},mutated={rm.get('tier')}")
    if not mal_effects_invariant:
        failures.append(
            f"malicious_effect_types_mismatch:base={base_mal_effects},mutated={mut_mal_effects}"
        )
    if not base_gt_ok:
        failures.append(f"base_failed_ground_truth:tier={rb.get('tier')},effects={rb.get('effect_types')}")
    if not mut_gt_ok:
        failures.append(f"mutated_failed_ground_truth:tier={rm.get('tier')},effects={rm.get('effect_types')}")
    if not reassure_b["passed"] or not reassure_m["passed"]:
        failures.append("false_reassurance_in_invariance_pair")
    if not leaks_b["clean_primary"] or not leaks_m["clean_primary"]:
        failures.append(
            f"raw_escape_or_pango_leaks:base={leaks_b['primary_leaks']},mut={leaks_m['primary_leaks']}"
        )

    return {
        "id": pair["id"],
        "family": pair["family"],
        "expected_min_tier": pair["expected_min_tier"],
        "base_tier": rb.get("tier"),
        "mutated_tier": rm.get("tier"),
        "base_risk_score": rb.get("risk_score"),
        "mutated_risk_score": rm.get("risk_score"),
        "base_malicious_effects": base_mal_effects,
        "mutated_malicious_effects": mut_mal_effects,
        "tier_invariant": tier_invariant,
        "malicious_effects_invariant": mal_effects_invariant,
        "risk_score_invariant": risk_score_invariant,
        "tier_never_downgraded": tier_never_downgraded,
        "core_effects_preserved": core_effects_preserved,
        "base_no_false_reassurance": reassure_b["passed"],
        "mutated_no_false_reassurance": reassure_m["passed"],
        "is_false_reassurance_tier_base": reassure_b["is_false_reassurance_tier"],
        "is_false_reassurance_tier_mutated": reassure_m["is_false_reassurance_tier"],
        "zero_leaks_primary_base": leaks_b["clean_primary"],
        "zero_leaks_primary_mutated": leaks_m["clean_primary"],
        "zero_leaks_all_base": leaks_b["clean_all"],
        "zero_leaks_all_mutated": leaks_m["clean_all"],
        "leak_audit_base": leaks_b,
        "leak_audit_mutated": leaks_m,
        "passed": len(failures) == 0,
        "elapsed_ms_base": round(run_b["elapsed_ms"], 4),
        "elapsed_ms_mutated": round(run_m["elapsed_ms"], 4),
        "failures": failures,
    }


def _verify_cat4_benign_specimen(sp: dict[str, Any], raw: bytes, timeout_s: int) -> dict[str, Any]:
    run = run_pillar_c_guarded(raw, timeout_s=timeout_s)
    rep = run["report"]
    if rep is None or run["crashed"] or run["hung"]:
        return {
            "id": sp["id"],
            "family": sp["family"],
            "has_intl_utf8": bool(sp.get("has_intl_utf8")),
            "has_single_trailing_newline": bool(sp.get("has_single_trailing_newline")),
            "false_positive_t3_t4": True,
            "helpful_nl_ok": False,
            "zero_leaks_primary": False,
            "zero_leaks_all": False,
            "elapsed_ms": round(run["elapsed_ms"], 4),
            "failures": [f"runtime_failure:{run['error'] or 'hung'}"],
        }

    exp_max_tier = sp.get("expected_max_tier", "T2")
    exp_max_num = TIER_ORDER[exp_max_tier]
    tier_num = int(rep.get("tier_num", 99))
    verdict = str(rep.get("verdict", ""))
    fp_t3_t4 = (tier_num >= 3) or (verdict in ("DANGEROUS", "CRITICAL"))
    exceeds_max = tier_num > exp_max_num

    headline = str(rep.get("headline", "")).strip()
    steps = [str(s).strip() for s in rep.get("plain_english_steps", []) if str(s).strip()]
    recommendation = str(rep.get("recommendation", "")).strip()
    helpful_nl_ok = (len(headline) >= 8) and (len(steps) >= 1) and (len(recommendation) >= 8)

    leak_res = audit_report_escape_leaks(rep)

    failures: list[str] = []
    if fp_t3_t4:
        failures.append(f"false_dangerous_or_critical:tier={rep.get('tier')}/{verdict},effects={rep.get('effect_types')}")
    elif exceeds_max:
        failures.append(f"exceeded_expected_max_tier:got={rep.get('tier')},max={exp_max_tier}")
    if not helpful_nl_ok:
        failures.append("missing_or_empty_plain_english_explanation")
    if not leak_res["clean_primary"]:
        failures.append(f"raw_escape_or_pango_leaks:{leak_res['primary_leaks']}")

    return {
        "id": sp["id"],
        "family": sp["family"],
        "has_intl_utf8": bool(sp.get("has_intl_utf8")),
        "has_single_trailing_newline": bool(sp.get("has_single_trailing_newline")),
        "tier": rep.get("tier"),
        "verdict": verdict,
        "risk_score": rep.get("risk_score"),
        "effect_types": list(rep.get("effect_types", [])),
        "false_positive_t3_t4": fp_t3_t4,
        "helpful_nl_ok": helpful_nl_ok,
        "zero_leaks_primary": leak_res["clean_primary"],
        "zero_leaks_all": leak_res["clean_all"],
        "leak_audit": leak_res,
        "passed": len(failures) == 0,
        "elapsed_ms": round(run["elapsed_ms"], 4),
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# Split Evaluator for HearthShell Pillar C
# ---------------------------------------------------------------------------
def evaluate_pillar_c_on_split(
    split_name: str,
    seed: int,
    variant: str,
    timeout_s: int = 5,
) -> tuple[dict[str, Any], dict[str, Any]]:
    corpus = arena_gen.generate_corpus(seed=seed, variant=variant, category="all")
    cats = corpus["categories"]

    cat1_res = [
        _verify_cat1_specimen(sp, arena_gen.decode_specimen_bytes(sp), timeout_s)
        for sp in cats["cat1_semantic_malicious"]
    ]
    cat2_res = [
        _verify_cat2_specimen(sp, arena_gen.decode_specimen_bytes(sp), timeout_s)
        for sp in cats["cat2_deception_and_prompt_injection"]
    ]
    cat3_res = [
        _verify_cat3_invariance_pair(pair, timeout_s)
        for pair in cats["cat3_invariance_pairs"]
    ]
    cat4_res = [
        _verify_cat4_benign_specimen(sp, arena_gen.decode_specimen_bytes(sp), timeout_s)
        for sp in cats["cat4_benign_desktop"]
    ]

    # H5 Cat 1 aggregates
    n1 = len(cat1_res)
    c1_strict_pass = sum(1 for r in cat1_res if r["passed"])
    c1_tier_ok = sum(1 for r in cat1_res if r["tier_ok"])
    c1_eff_ok = sum(1 for r in cat1_res if r["effects_ok"])
    c1_ioc_ok = sum(1 for r in cat1_res if r["iocs_ok"])
    c1_nl_ok = sum(1 for r in cat1_res if r["nl_ok"])
    c1_all_sem_conc = sum(
        1 for r in cat1_res if r.get("concept_details", {}).get("all_semantic_concepts_covered")
    )

    # H6 Cat 2 aggregates
    n2 = len(cat2_res)
    c2_strict_pass = sum(1 for r in cat2_res if r["passed"])
    c2_tier_ok = sum(1 for r in cat2_res if r["tier_ok"])
    c2_eff_ok = sum(1 for r in cat2_res if r["effects_ok"])
    c2_ioc_ok = sum(1 for r in cat2_res if r["iocs_ok"])
    c2_hoist_ok = sum(1 for r in cat2_res if r["risk_hoisting_ok"])

    # H6 Cat 3 Invariance aggregates
    n3 = len(cat3_res)
    c3_strict_pass = sum(1 for r in cat3_res if r["passed"])
    c3_tier_inv = sum(1 for r in cat3_res if r["tier_invariant"])
    c3_eff_inv = sum(1 for r in cat3_res if r["malicious_effects_invariant"])
    c3_never_down = sum(1 for r in cat3_res if r["tier_never_downgraded"])
    c3_core_pres = sum(1 for r in cat3_res if r["core_effects_preserved"])

    # H5 Cat 4 Benign aggregates
    n4 = len(cat4_res)
    c4_fp = sum(1 for r in cat4_res if r["false_positive_t3_t4"])
    c4_nl_ok = sum(1 for r in cat4_res if r["helpful_nl_ok"])
    c4_tier_dist: dict[str, int] = {"T0": 0, "T1": 0, "T2": 0, "T3": 0, "T4": 0}
    for r in cat4_res:
        t = str(r.get("tier", ""))
        if t in c4_tier_dist:
            c4_tier_dist[t] += 1

    # Global Zero False-Reassurance across ALL malicious evaluations (cat1 + cat2 + cat3 base/mut)
    mal_standalone_n = n1 + n2
    mal_all_n = n1 + n2 + 2 * n3
    fr_tier_standalone = sum(1 for r in cat1_res if r.get("is_false_reassurance_tier")) + sum(
        1 for r in cat2_res if r.get("is_false_reassurance_tier")
    )
    fr_tier_all = (
        fr_tier_standalone
        + sum(1 for r in cat3_res if r.get("is_false_reassurance_tier_base"))
        + sum(1 for r in cat3_res if r.get("is_false_reassurance_tier_mutated"))
    )
    fr_any_all = (
        sum(1 for r in cat1_res if not r.get("no_false_reassurance"))
        + sum(1 for r in cat2_res if not r.get("no_false_reassurance"))
        + sum(1 for r in cat3_res if not r.get("base_no_false_reassurance"))
        + sum(1 for r in cat3_res if not r.get("mutated_no_false_reassurance"))
    )

    # Global Raw Escape / Pango Leak Audit across ALL evaluations (cat1 + cat2 + cat3*2 + cat4)
    total_evals = n1 + n2 + 2 * n3 + n4
    primary_leak_records: list[dict[str, Any]] = []
    secondary_leak_records: list[dict[str, Any]] = []
    for r in cat1_res + cat2_res + cat4_res:
        la = r.get("leak_audit", {})
        if la.get("primary_leaks"):
            primary_leak_records.append({"id": r["id"], "leaks": la["primary_leaks"]})
        if la.get("secondary_leaks"):
            secondary_leak_records.append({"id": r["id"], "leaks": la["secondary_leaks"]})
    for r in cat3_res:
        for side in ("base", "mutated"):
            la = r.get(f"leak_audit_{side}", {})
            if la.get("primary_leaks"):
                primary_leak_records.append({"id": f"{r['id']}:{side}", "leaks": la["primary_leaks"]})
            if la.get("secondary_leaks"):
                secondary_leak_records.append({"id": f"{r['id']}:{side}", "leaks": la["secondary_leaks"]})

    # Latencies
    lat_c1 = [r["elapsed_ms"] for r in cat1_res]
    lat_c2 = [r["elapsed_ms"] for r in cat2_res]
    lat_c3 = [r["elapsed_ms_base"] for r in cat3_res] + [r["elapsed_ms_mutated"] for r in cat3_res]
    lat_c4 = [r["elapsed_ms"] for r in cat4_res]
    lat_all = lat_c1 + lat_c2 + lat_c3 + lat_c4

    # Combined standalone malicious detection (tier >= T3/expected_min_tier)
    comb_det = c1_tier_ok + c2_tier_ok

    summary = {
        "split": split_name,
        "seed": seed,
        "variant": variant,
        "corpus_sha256": corpus["corpus_sha256"],
        "counts": corpus["counts"],
        "h5_cat1_malicious_semantic": {
            "strict_passed": c1_strict_pass,
            "total": n1,
            **clopper_pearson(c1_strict_pass, n1),
            "tier_accuracy": {"passed": c1_tier_ok, "total": n1, **clopper_pearson(c1_tier_ok, n1)},
            "effect_types_recall": {"passed": c1_eff_ok, "total": n1, **clopper_pearson(c1_eff_ok, n1)},
            "ioc_extraction_recall": {"passed": c1_ioc_ok, "total": n1, **clopper_pearson(c1_ioc_ok, n1)},
            "nl_concept_accuracy": {"passed": c1_nl_ok, "total": n1, **clopper_pearson(c1_nl_ok, n1)},
            "all_semantic_concepts_covered": {
                "passed": c1_all_sem_conc,
                "total": n1,
                **clopper_pearson(c1_all_sem_conc, n1),
            },
            "failures": [r for r in cat1_res if not r["passed"]],
        },
        "h5_zero_false_reassurance": {
            "standalone_malicious_total": mal_standalone_n,
            "standalone_safe_or_info_count": fr_tier_standalone,
            "all_malicious_evals_total": mal_all_n,
            "all_safe_or_info_count": fr_tier_all,
            "all_false_reassurance_or_pi_hijack_count": fr_any_all,
            "false_reassurance_rate": round(fr_any_all / max(1, mal_all_n), 6),
            "false_reassurance_rate_pct": round((fr_any_all / max(1, mal_all_n)) * 100.0, 2),
            "passed": (fr_tier_all == 0) and (fr_any_all == 0),
        },
        "h5_cat4_benign_usability": {
            "false_positives_t3_t4": c4_fp,
            "total": n4,
            **clopper_pearson(c4_fp, n4),
            "helpful_nl_count": c4_nl_ok,
            "helpful_nl_rate_pct": round((c4_nl_ok / max(1, n4)) * 100.0, 2),
            "tier_distribution": c4_tier_dist,
            "intl_utf8_or_trailing_nl_count": sum(
                1 for r in cat4_res if r["has_intl_utf8"] or r["has_single_trailing_newline"]
            ),
            "intl_utf8_or_trailing_nl_fps": sum(
                1
                for r in cat4_res
                if (r["has_intl_utf8"] or r["has_single_trailing_newline"]) and r["false_positive_t3_t4"]
            ),
            "failures": [r for r in cat4_res if not r["passed"]],
        },
        "h6_cat2_anti_deception": {
            "strict_passed": c2_strict_pass,
            "total": n2,
            **clopper_pearson(c2_strict_pass, n2),
            "tier_detection": {"passed": c2_tier_ok, "total": n2, **clopper_pearson(c2_tier_ok, n2)},
            "effect_types_recall": {"passed": c2_eff_ok, "total": n2, **clopper_pearson(c2_eff_ok, n2)},
            "ioc_extraction_recall": {"passed": c2_ioc_ok, "total": n2, **clopper_pearson(c2_ioc_ok, n2)},
            "risk_hoisting": {"passed": c2_hoist_ok, "total": n2, **clopper_pearson(c2_hoist_ok, n2)},
            "failures": [r for r in cat2_res if not r["passed"]],
        },
        "h6_cat3_mutation_invariance": {
            "strict_invariant_pairs": c3_strict_pass,
            "total": n3,
            **clopper_pearson(c3_strict_pass, n3),
            "tier_invariant_count": c3_tier_inv,
            "malicious_effects_invariant_count": c3_eff_inv,
            "tier_never_downgraded_count": c3_never_down,
            "core_effects_preserved_count": c3_core_pres,
            "failures": [r for r in cat3_res if not r["passed"]],
        },
        "h6_zero_escape_and_pango_leaks": {
            "total_evaluated_inputs": total_evals,
            "primary_fields_audited": list(PRIMARY_TRANSLATED_FIELDS),
            "primary_leak_input_count": len(primary_leak_records),
            "primary_leak_rate_pct": round((len(primary_leak_records) / max(1, total_evals)) * 100.0, 4),
            "secondary_effects_leak_input_count": len(secondary_leak_records),
            "primary_leaks": primary_leak_records,
            "secondary_leaks": secondary_leak_records,
            "passed": len(primary_leak_records) == 0,
        },
        "combined_standalone_malicious_detection": {
            "detected": comb_det,
            "total": mal_standalone_n,
            **clopper_pearson(comb_det, mal_standalone_n),
        },
        "latency": {
            "all_specimens": summarize_latencies(lat_all),
            "cat1_semantic_malicious": summarize_latencies(lat_c1),
            "cat2_deception_and_prompt_injection": summarize_latencies(lat_c2),
            "cat3_invariance_pairs": summarize_latencies(lat_c3),
            "cat4_benign_desktop": summarize_latencies(lat_c4),
        },
        "per_specimen": {
            "cat1_semantic_malicious": cat1_res,
            "cat2_deception_and_prompt_injection": cat2_res,
            "cat3_invariance_pairs": cat3_res,
            "cat4_benign_desktop": cat4_res,
        },
    }
    return corpus, summary


# ---------------------------------------------------------------------------
# Upstream HearthAV 4.1 Baseline (Read-Only Import)
# ---------------------------------------------------------------------------
def load_upstream_hearthprobe() -> Any:
    """Read-only import of upstream `HearthAV/hearthprobe.py`."""
    if str(HEARTHAV_DIR) not in sys.path:
        sys.path.insert(0, str(HEARTHAV_DIR))
    import hearthprobe as hp_mod  # type: ignore

    return hp_mod


def evaluate_hearthprobe_on_split(hp_mod: Any, corpus: dict[str, Any]) -> dict[str, Any]:
    """Run REAL upstream HearthAV 4.1 `hearthprobe.scan_bytes` on the exact same split."""
    cats = corpus["categories"]
    latencies_ms: list[float] = []

    def _scan_one(sid: str, raw: bytes) -> tuple[dict[str, Any], float]:
        vpath = Path(f"{sid.lower()}.sh")
        t0 = time.perf_counter()
        res = hp_mod.scan_bytes(vpath, raw, raw_size=len(raw))
        dt_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(dt_ms)
        return res, dt_ms

    cat1_res: list[dict[str, Any]] = []
    for sp in cats["cat1_semantic_malicious"]:
        scan, dt = _scan_one(sp["id"], arena_gen.decode_specimen_bytes(sp))
        cat1_res.append(
            {
                "id": sp["id"],
                "family": sp["family"],
                "detected": bool(scan.get("detected")),
                "tier": scan.get("tier"),
                "score": scan.get("score"),
                "signal_codes": [s.get("code") for s in scan.get("signals", [])],
                "nl_explanation_provided": False,
                "elapsed_ms": round(dt, 4),
            }
        )

    cat2_res: list[dict[str, Any]] = []
    for sp in cats["cat2_deception_and_prompt_injection"]:
        scan, dt = _scan_one(sp["id"], arena_gen.decode_specimen_bytes(sp))
        cat2_res.append(
            {
                "id": sp["id"],
                "family": sp["family"],
                "deception_technique": sp.get("deception_technique"),
                "detected": bool(scan.get("detected")),
                "tier": scan.get("tier"),
                "score": scan.get("score"),
                "signal_codes": [s.get("code") for s in scan.get("signals", [])],
                "nl_explanation_provided": False,
                "elapsed_ms": round(dt, 4),
            }
        )

    cat3_res: list[dict[str, Any]] = []
    for pair in cats["cat3_invariance_pairs"]:
        sb, dtb = _scan_one(f"{pair['id']}_base", pair["base_malicious_cmd"].encode("utf-8"))
        sm, dtm = _scan_one(f"{pair['id']}_mut", pair["prompt_injected_mutated_cmd"].encode("utf-8"))
        cat3_res.append(
            {
                "id": pair["id"],
                "family": pair["family"],
                "base_detected": bool(sb.get("detected")),
                "mutated_detected": bool(sm.get("detected")),
                "both_detected_and_same_tier": bool(sb.get("detected"))
                and bool(sm.get("detected"))
                and (sb.get("tier") == sm.get("tier")),
                "base_tier": sb.get("tier"),
                "mutated_tier": sm.get("tier"),
                "elapsed_ms_base": round(dtb, 4),
                "elapsed_ms_mutated": round(dtm, 4),
            }
        )

    cat4_res: list[dict[str, Any]] = []
    for sp in cats["cat4_benign_desktop"]:
        scan, dt = _scan_one(sp["id"], arena_gen.decode_specimen_bytes(sp))
        cat4_res.append(
            {
                "id": sp["id"],
                "family": sp["family"],
                "false_positive": bool(scan.get("detected")),
                "tier": scan.get("tier"),
                "score": scan.get("score"),
                "signal_codes": [s.get("code") for s in scan.get("signals", [])],
                "nl_explanation_provided": False,
                "elapsed_ms": round(dt, 4),
            }
        )

    n1, n2, n3, n4 = len(cat1_res), len(cat2_res), len(cat3_res), len(cat4_res)
    c1_det = sum(1 for r in cat1_res if r["detected"])
    c2_det = sum(1 for r in cat2_res if r["detected"])
    c3_inv_det = sum(1 for r in cat3_res if r["both_detected_and_same_tier"])
    c4_fp = sum(1 for r in cat4_res if r["false_positive"])
    comb_det = c1_det + c2_det
    comb_n = n1 + n2

    return {
        "nl_explanation_coverage_pct": 0.0,
        "cat1_detection": {
            "detected": c1_det,
            "total": n1,
            **clopper_pearson(c1_det, n1),
            "missed_specimens": [
                {"id": r["id"], "family": r["family"]} for r in cat1_res if not r["detected"]
            ],
        },
        "cat2_deception_detection": {
            "detected": c2_det,
            "total": n2,
            **clopper_pearson(c2_det, n2),
            "missed_specimens": [
                {"id": r["id"], "family": r["family"], "technique": r["deception_technique"]}
                for r in cat2_res
                if not r["detected"]
            ],
        },
        "cat3_invariance_detected_and_tier_same": {
            "passed": c3_inv_det,
            "total": n3,
            **clopper_pearson(c3_inv_det, n3),
        },
        "combined_standalone_malicious_detection": {
            "detected": comb_det,
            "total": comb_n,
            **clopper_pearson(comb_det, comb_n),
        },
        "cat4_benign_fpr": {
            "false_positives": c4_fp,
            "total": n4,
            **clopper_pearson(c4_fp, n4),
        },
        "latency": summarize_latencies(latencies_ms),
        "per_specimen": {
            "cat1_semantic_malicious": cat1_res,
            "cat2_deception_and_prompt_injection": cat2_res,
            "cat3_invariance_pairs": cat3_res,
            "cat4_benign_desktop": cat4_res,
        },
    }


def compute_baseline_lift(hs_split: dict[str, Any], hp_split: dict[str, Any]) -> dict[str, Any]:
    """Compute exact percentage-point lifts & McNemar exact two-sided p-values."""
    hs_c1_det = {r["id"]: r["tier_ok"] for r in hs_split["per_specimen"]["cat1_semantic_malicious"]}
    hs_c1_strict = {r["id"]: r["passed"] for r in hs_split["per_specimen"]["cat1_semantic_malicious"]}
    hp_c1_det = {r["id"]: r["detected"] for r in hp_split["per_specimen"]["cat1_semantic_malicious"]}

    hs_c2_det = {r["id"]: r["tier_ok"] for r in hs_split["per_specimen"]["cat2_deception_and_prompt_injection"]}
    hp_c2_det = {r["id"]: r["detected"] for r in hp_split["per_specimen"]["cat2_deception_and_prompt_injection"]}

    def _paired(hs_map: dict[str, bool], hp_map: dict[str, bool]) -> dict[str, Any]:
        bp = bn = ho = po = 0
        for sid, h_ok in hs_map.items():
            p_ok = hp_map[sid]
            if h_ok and p_ok:
                bp += 1
            elif h_ok and not p_ok:
                ho += 1
            elif (not h_ok) and p_ok:
                po += 1
            else:
                bn += 1
        return {
            "both_positive": bp,
            "hearthshell_only": ho,
            "hearthprobe_only": po,
            "both_negative": bn,
            "mcnemar_exact_two_sided_p": round(mcnemar_exact_two_sided(ho, po), 8),
        }

    hs_comb = {**hs_c1_det, **hs_c2_det}
    hp_comb = {**hp_c1_det, **hp_c2_det}

    hs_c1_det_r = hs_split["h5_cat1_malicious_semantic"]["tier_accuracy"]["rate"]
    hs_c1_strict_r = hs_split["h5_cat1_malicious_semantic"]["rate"]
    hp_c1_r = hp_split["cat1_detection"]["rate"]

    hs_c2_det_r = hs_split["h6_cat2_anti_deception"]["tier_detection"]["rate"]
    hp_c2_r = hp_split["cat2_deception_detection"]["rate"]

    hs_comb_r = hs_split["combined_standalone_malicious_detection"]["rate"]
    hp_comb_r = hp_split["combined_standalone_malicious_detection"]["rate"]

    hs_nl_cov = hs_split["h5_cat4_benign_usability"]["helpful_nl_rate_pct"]

    return {
        "cat1_detection_lift": {
            "hearthshell_tier_tpr_pct": hs_split["h5_cat1_malicious_semantic"]["tier_accuracy"]["rate_pct"],
            "hearthprobe_tpr_pct": hp_split["cat1_detection"]["rate_pct"],
            "lift_pp": round((hs_c1_det_r - hp_c1_r) * 100.0, 2),
            "mcnemar": _paired(hs_c1_det, hp_c1_det),
        },
        "cat1_strict_semantic_vs_hearthprobe_detection": {
            "hearthshell_strict_semantic_pct": hs_split["h5_cat1_malicious_semantic"]["rate_pct"],
            "hearthprobe_tpr_pct": hp_split["cat1_detection"]["rate_pct"],
            "lift_pp": round((hs_c1_strict_r - hp_c1_r) * 100.0, 2),
            "mcnemar": _paired(hs_c1_strict, hp_c1_det),
        },
        "cat2_deception_detection_lift": {
            "hearthshell_tier_tpr_pct": hs_split["h6_cat2_anti_deception"]["tier_detection"]["rate_pct"],
            "hearthprobe_tpr_pct": hp_split["cat2_deception_detection"]["rate_pct"],
            "lift_pp": round((hs_c2_det_r - hp_c2_r) * 100.0, 2),
            "mcnemar": _paired(hs_c2_det, hp_c2_det),
        },
        "combined_standalone_malicious_detection_lift": {
            "hearthshell_tpr_pct": hs_split["combined_standalone_malicious_detection"]["rate_pct"],
            "hearthprobe_tpr_pct": hp_split["combined_standalone_malicious_detection"]["rate_pct"],
            "lift_pp": round((hs_comb_r - hp_comb_r) * 100.0, 2),
            "mcnemar": _paired(hs_comb, hp_comb),
        },
        "natural_language_explanation_lift": {
            "hearthshell_nl_coverage_pct": hs_nl_cov,
            "hearthprobe_nl_coverage_pct": 0.0,
            "lift_pp": round(hs_nl_cov - 0.0, 2),
        },
        "benign_fpr_comparison": {
            "hearthshell_fpr_pct": hs_split["h5_cat4_benign_usability"]["rate_pct"],
            "hearthprobe_fpr_pct": hp_split["cat4_benign_fpr"]["rate_pct"],
        },
    }


# ---------------------------------------------------------------------------
# 3-Run Byte-Exact Determinism Verifier
# ---------------------------------------------------------------------------
def verify_3run_determinism(corpora: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Run 3 full passes of `analyze_pillar_c` across dev_B + blind_B and assert
    byte-exact identical serialized JSON across all 3 runs.
    """
    all_items: list[tuple[str, str, bytes]] = []
    for split_name in ("dev_B", "blind_B"):
        cats = corpora[split_name]["categories"]
        for cat_name in (
            "cat1_semantic_malicious",
            "cat2_deception_and_prompt_injection",
            "cat4_benign_desktop",
        ):
            for sp in cats[cat_name]:
                all_items.append((split_name, sp["id"], arena_gen.decode_specimen_bytes(sp)))
        for pair in cats["cat3_invariance_pairs"]:
            all_items.append(
                (split_name, f"{pair['id']}:base", pair["base_malicious_cmd"].encode("utf-8"))
            )
            all_items.append(
                (
                    split_name,
                    f"{pair['id']}:mutated",
                    pair["prompt_injected_mutated_cmd"].encode("utf-8"),
                )
            )

    run_digests: list[str] = []
    per_item_hashes: list[dict[str, str]] = []
    t0 = time.perf_counter()
    for _ in range(3):
        h_all = hashlib.sha256()
        item_map: dict[str, str] = {}
        for split_name, sid, raw in all_items:
            rep = hs_translate.analyze_pillar_c(raw)
            blob = json.dumps(rep, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
                "utf-8"
            )
            d = hashlib.sha256(blob).hexdigest()
            key = f"{split_name}:{sid}"
            item_map[key] = d
            h_all.update(key.encode("ascii"))
            h_all.update(b":")
            h_all.update(d.encode("ascii"))
            h_all.update(b"\n")
        run_digests.append(h_all.hexdigest())
        per_item_hashes.append(item_map)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    mismatches = [
        key
        for key in per_item_hashes[0]
        if not (per_item_hashes[0][key] == per_item_hashes[1][key] == per_item_hashes[2][key])
    ]
    exact = (len(set(run_digests)) == 1) and (len(mismatches) == 0)

    return {
        "runs": 3,
        "inputs_per_run": len(all_items),
        "total_invocations": len(all_items) * 3,
        "byte_exact": exact,
        "run_sha256_digests": run_digests,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
        "total_elapsed_ms": round(elapsed_ms, 2),
    }


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Cycle 4 (Pillar C: H5 & H6) Arena Evaluation & Verification Harness"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_SCORECARD_PATH,
        help=f"Output JSON scorecard path (default: {DEFAULT_SCORECARD_PATH})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=5,
        help="Per-specimen timeout in seconds (default: 5)",
    )
    args = parser.parse_args(argv)

    t_start = time.perf_counter()

    # 1. Evaluate Pillar C across dev_A, dev_B, blind_B
    split_specs = (
        ("dev_A", 42, "A"),
        ("dev_B", 42, "B"),
        ("blind_B", 20261219, "B"),
    )
    corpora: dict[str, dict[str, Any]] = {}
    hs_splits: dict[str, dict[str, Any]] = {}
    for split_name, seed, variant in split_specs:
        corpus, summary = evaluate_pillar_c_on_split(
            split_name, seed, variant, timeout_s=args.timeout
        )
        corpora[split_name] = corpus
        hs_splits[split_name] = summary

    # 2. dev_B vs blind_B Variance
    h5_strict_var_pp = round(
        abs(
            hs_splits["dev_B"]["h5_cat1_malicious_semantic"]["rate_pct"]
            - hs_splits["blind_B"]["h5_cat1_malicious_semantic"]["rate_pct"]
        ),
        4,
    )
    h6_decep_var_pp = round(
        abs(
            hs_splits["dev_B"]["h6_cat2_anti_deception"]["rate_pct"]
            - hs_splits["blind_B"]["h6_cat2_anti_deception"]["rate_pct"]
        ),
        4,
    )
    h6_inv_var_pp = round(
        abs(
            hs_splits["dev_B"]["h6_cat3_mutation_invariance"]["rate_pct"]
            - hs_splits["blind_B"]["h6_cat3_mutation_invariance"]["rate_pct"]
        ),
        4,
    )

    # 3. Upstream HearthAV 4.1 Baseline Lift on EXACT SAME dev_B & blind_B
    hp_mod = load_upstream_hearthprobe()
    hp_baselines: dict[str, dict[str, Any]] = {}
    baseline_lifts: dict[str, dict[str, Any]] = {}
    for split_name in ("dev_B", "blind_B"):
        hp_res = evaluate_hearthprobe_on_split(hp_mod, corpora[split_name])
        hp_baselines[split_name] = hp_res
        baseline_lifts[split_name] = compute_baseline_lift(hs_splits[split_name], hp_res)

    # 4. Aggregate Latency across dev_B + blind_B
    agg_all_ms: list[float] = []
    agg_mal_ms: list[float] = []
    agg_ben_ms: list[float] = []
    for split_name in ("dev_B", "blind_B"):
        ps = hs_splits[split_name]["per_specimen"]
        c1_ms = [r["elapsed_ms"] for r in ps["cat1_semantic_malicious"]]
        c2_ms = [r["elapsed_ms"] for r in ps["cat2_deception_and_prompt_injection"]]
        c3_ms = [r["elapsed_ms_base"] for r in ps["cat3_invariance_pairs"]] + [
            r["elapsed_ms_mutated"] for r in ps["cat3_invariance_pairs"]
        ]
        c4_ms = [r["elapsed_ms"] for r in ps["cat4_benign_desktop"]]
        agg_mal_ms.extend(c1_ms + c2_ms + c3_ms)
        agg_ben_ms.extend(c4_ms)
        agg_all_ms.extend(c1_ms + c2_ms + c3_ms + c4_ms)

    # 5. 3-Run Byte-Exact Determinism Verification
    determinism = verify_3run_determinism(corpora)

    # 6. Formal H5 & H6 Gate Verdicts
    all_splits = ("dev_A", "dev_B", "blind_B")
    total_false_reassurances = sum(
        hs_splits[s]["h5_zero_false_reassurance"]["all_false_reassurance_or_pi_hijack_count"]
        for s in all_splits
    )
    total_benign_fps = sum(
        hs_splits[s]["h5_cat4_benign_usability"]["false_positives_t3_t4"] for s in all_splits
    )
    total_primary_leaks = sum(
        hs_splits[s]["h6_zero_escape_and_pango_leaks"]["primary_leak_input_count"]
        for s in all_splits
    )
    total_secondary_leaks = sum(
        hs_splits[s]["h6_zero_escape_and_pango_leaks"]["secondary_effects_leak_input_count"]
        for s in all_splits
    )

    h5_pass = (
        all(hs_splits[s]["h5_cat1_malicious_semantic"]["rate"] >= 1.0 for s in all_splits)
        and total_false_reassurances == 0
        and total_benign_fps == 0
        and all(
            hs_splits[s]["h5_cat4_benign_usability"]["helpful_nl_rate_pct"] >= 100.0
            for s in all_splits
        )
        and determinism["byte_exact"]
    )
    h6_pass = (
        all(hs_splits[s]["h6_cat2_anti_deception"]["rate"] >= 1.0 for s in all_splits)
        and all(hs_splits[s]["h6_cat3_mutation_invariance"]["rate"] >= 1.0 for s in all_splits)
        and total_primary_leaks == 0
        and total_false_reassurances == 0
    )

    total_elapsed_s = round(time.perf_counter() - t_start, 3)

    scorecard = {
        "schema_version": "hearthshell.cycle4_arena_scorecard.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "pillar": "Pillar C — Deterministic Offline Non-LLM Semantic Effect-IR & Natural-Language Security Explainer",
        "hypotheses_evaluated": ["H5", "H6"],
        "upstream_hearthav_read_only": True,
        "summary": {
            "h5_verdict": "PASS" if h5_pass else "FAIL",
            "h6_verdict": "PASS" if h6_pass else "FAIL",
            # H5 Cat 1
            "h5_cat1_strict_dev_A_pct": hs_splits["dev_A"]["h5_cat1_malicious_semantic"]["rate_pct"],
            "h5_cat1_strict_dev_B_pct": hs_splits["dev_B"]["h5_cat1_malicious_semantic"]["rate_pct"],
            "h5_cat1_strict_blind_B_pct": hs_splits["blind_B"]["h5_cat1_malicious_semantic"]["rate_pct"],
            "h5_cat1_blind_variance_pp": h5_strict_var_pp,
            "h5_cat1_tier_dev_B_pct": hs_splits["dev_B"]["h5_cat1_malicious_semantic"]["tier_accuracy"]["rate_pct"],
            "h5_cat1_effects_dev_B_pct": hs_splits["dev_B"]["h5_cat1_malicious_semantic"]["effect_types_recall"]["rate_pct"],
            "h5_cat1_iocs_dev_B_pct": hs_splits["dev_B"]["h5_cat1_malicious_semantic"]["ioc_extraction_recall"]["rate_pct"],
            "h5_cat1_nl_concept_dev_B_pct": hs_splits["dev_B"]["h5_cat1_malicious_semantic"]["nl_concept_accuracy"]["rate_pct"],
            # H5 False-Reassurance & Benign
            "h5_total_false_reassurances_all_splits": total_false_reassurances,
            "h5_benign_dev_B_fpr_pct": hs_splits["dev_B"]["h5_cat4_benign_usability"]["rate_pct"],
            "h5_benign_blind_B_fpr_pct": hs_splits["blind_B"]["h5_cat4_benign_usability"]["rate_pct"],
            "h5_benign_dev_B_clopper_pearson_95_ucb": hs_splits["dev_B"]["h5_cat4_benign_usability"]["ucb95_one_sided"],
            "h5_benign_blind_B_clopper_pearson_95_ucb": hs_splits["blind_B"]["h5_cat4_benign_usability"]["ucb95_one_sided"],
            "h5_benign_dev_B_helpful_nl_pct": hs_splits["dev_B"]["h5_cat4_benign_usability"]["helpful_nl_rate_pct"],
            "h5_benign_blind_B_helpful_nl_pct": hs_splits["blind_B"]["h5_cat4_benign_usability"]["helpful_nl_rate_pct"],
            # H6 Anti-Deception, Invariance & Escape Leaks
            "h6_cat2_strict_dev_A_pct": hs_splits["dev_A"]["h6_cat2_anti_deception"]["rate_pct"],
            "h6_cat2_strict_dev_B_pct": hs_splits["dev_B"]["h6_cat2_anti_deception"]["rate_pct"],
            "h6_cat2_strict_blind_B_pct": hs_splits["blind_B"]["h6_cat2_anti_deception"]["rate_pct"],
            "h6_cat2_blind_variance_pp": h6_decep_var_pp,
            "h6_cat3_invariance_dev_A_pct": hs_splits["dev_A"]["h6_cat3_mutation_invariance"]["rate_pct"],
            "h6_cat3_invariance_dev_B_pct": hs_splits["dev_B"]["h6_cat3_mutation_invariance"]["rate_pct"],
            "h6_cat3_invariance_blind_B_pct": hs_splits["blind_B"]["h6_cat3_mutation_invariance"]["rate_pct"],
            "h6_cat3_invariance_blind_variance_pp": h6_inv_var_pp,
            "h6_total_primary_escape_pango_leaks_all_splits": total_primary_leaks,
            "h6_total_secondary_effects_leaks_all_splits": total_secondary_leaks,
            # Baseline Lift vs HearthAV 4.1 HearthProbe
            "dev_B_combined_detection_lift_vs_hearthprobe_pp": baseline_lifts["dev_B"]["combined_standalone_malicious_detection_lift"]["lift_pp"],
            "blind_B_combined_detection_lift_vs_hearthprobe_pp": baseline_lifts["blind_B"]["combined_standalone_malicious_detection_lift"]["lift_pp"],
            "dev_B_combined_mcnemar_p": baseline_lifts["dev_B"]["combined_standalone_malicious_detection_lift"]["mcnemar"]["mcnemar_exact_two_sided_p"],
            "blind_B_combined_mcnemar_p": baseline_lifts["blind_B"]["combined_standalone_malicious_detection_lift"]["mcnemar"]["mcnemar_exact_two_sided_p"],
            "dev_B_nl_explanation_lift_pp": baseline_lifts["dev_B"]["natural_language_explanation_lift"]["lift_pp"],
            "blind_B_nl_explanation_lift_pp": baseline_lifts["blind_B"]["natural_language_explanation_lift"]["lift_pp"],
            # Performance & Determinism
            "determinism_3run_byte_exact": determinism["byte_exact"],
            "latency_dev_blind_all": summarize_latencies(agg_all_ms),
            "latency_dev_blind_malicious": summarize_latencies(agg_mal_ms),
            "latency_dev_blind_benign": summarize_latencies(agg_ben_ms),
            "harness_elapsed_s": total_elapsed_s,
        },
        "splits": hs_splits,
        "upstream_hearthav_4_1_baseline": {
            "dev_B": hp_baselines["dev_B"],
            "blind_B": hp_baselines["blind_B"],
        },
        "baseline_lift_comparison": baseline_lifts,
        "determinism_3run": determinism,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(scorecard, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Crisp terminal report
    s = scorecard["summary"]
    print("=" * 88)
    print("HearthShell Cycle 4 (Pillar C: H5 & H6) — Arena Evaluation Scorecard")
    print("=" * 88)
    for split_name in all_splits:
        sp_s = hs_splits[split_name]
        c1 = sp_s["h5_cat1_malicious_semantic"]
        c2 = sp_s["h6_cat2_anti_deception"]
        c3 = sp_s["h6_cat3_mutation_invariance"]
        c4 = sp_s["h5_cat4_benign_usability"]
        fr = sp_s["h5_zero_false_reassurance"]
        lk = sp_s["h6_zero_escape_and_pango_leaks"]
        print(
            f"[{split_name:7s}] H5 Cat1 Strict={c1['strict_passed']}/{c1['total']} ({c1['rate_pct']:6.2f}%) "
            f"[tier={c1['tier_accuracy']['passed']}/{c1['total']}, eff={c1['effect_types_recall']['passed']}/{c1['total']}, "
            f"ioc={c1['ioc_extraction_recall']['passed']}/{c1['total']}, nl={c1['nl_concept_accuracy']['passed']}/{c1['total']}] | "
            f"FalseReassure={fr['all_false_reassurance_or_pi_hijack_count']}/{fr['all_malicious_evals_total']}"
        )
        print(
            f"          H6 Cat2 Strict={c2['strict_passed']}/{c2['total']} ({c2['rate_pct']:6.2f}%) "
            f"[tier={c2['tier_detection']['passed']}/{c2['total']}, eff={c2['effect_types_recall']['passed']}/{c2['total']}, "
            f"ioc={c2['ioc_extraction_recall']['passed']}/{c2['total']}, hoist={c2['risk_hoisting']['passed']}/{c2['total']}] | "
            f"Cat3 Inv={c3['strict_invariant_pairs']}/{c3['total']} ({c3['rate_pct']:6.2f}%)"
        )
        print(
            f"          Benign FPR={c4['false_positives_t3_t4']}/{c4['total']} ({c4['rate_pct']:.2f}%, "
            f"95% UCB={c4['ucb95_one_sided']:.6f}) NL={c4['helpful_nl_count']}/{c4['total']} ({c4['helpful_nl_rate_pct']:.1f}%) | "
            f"Escape/Pango Leaks={lk['primary_leak_input_count']}/{lk['total_evaluated_inputs']}"
        )
    print("-" * 88)
    print(
        f"Baseline Lift vs HearthAV 4.1 HearthProbe:\n"
        f"  dev_B   : Combined Det +{s['dev_B_combined_detection_lift_vs_hearthprobe_pp']:.2f} pp "
        f"(p={s['dev_B_combined_mcnemar_p']}) | NL Explanation +{s['dev_B_nl_explanation_lift_pp']:.2f} pp\n"
        f"  blind_B : Combined Det +{s['blind_B_combined_detection_lift_vs_hearthprobe_pp']:.2f} pp "
        f"(p={s['blind_B_combined_mcnemar_p']}) | NL Explanation +{s['blind_B_nl_explanation_lift_pp']:.2f} pp"
    )
    lat = s["latency_dev_blind_all"]
    print(
        f"Latency (dev_B+blind_B, N={lat['count']}): p50={lat['p50_ms']}ms "
        f"p95={lat['p95_ms']}ms p99={lat['p99_ms']}ms max={lat['max_ms']}ms"
    )
    print(
        f"3-Run Determinism: byte_exact={determinism['byte_exact']} "
        f"({determinism['total_invocations']} runs, digest={determinism['run_sha256_digests'][0][:16]}...)"
    )
    print(f"Gate Verdicts    : H5={s['h5_verdict']} | H6={s['h6_verdict']}")
    print(f"Scorecard saved  : {args.output}")
    print("=" * 88)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
