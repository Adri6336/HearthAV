#!/usr/bin/env python3
"""
HearthShell Cycle 3 (Pillar B: H3 & H4) — Arena Evaluation & Benchmarking Harness
=================================================================================
Evaluates HearthShell Pillar B (`analyze_pillar_b`) across THREE independent suites:
  - dev_A   (seed=42, variant=A)
  - dev_B   (seed=42, variant=B)
  - blind_B (seed=20261219, variant=B)

Measures:
  H3 (Resolvable Obfuscation Recovery):
    - Genuine AST/provenance recovery TPR across all Category 1 scenarios
      (verifying actual expected hidden commands, URLs, sinks, tokens, env hooks,
      and extracted ELF artifacts in evaluated provenance — NOT raw Layer 0 text
      and NOT merely flagging "something looked weird")
    - dev_B vs blind_B TPR variance (target <= 1.0 pp)
    - Exact Clopper-Pearson 95% confidence bounds
  H4 (Opaque Dynamic Execution & Anti-Shadowing):
    - Detection TPR across all Category 2 opaque / runtime-keyed / unresolvable /
      RS-05 shadowed-eval / decompression-bomb / depth-bomb scenarios
    - Strict anti-shadowing check (`must_not_allowlist` -> benign_allowlisted_evals == [])
    - Bomb resilience: 0 OOMs, 0 hangs, 0 crashes, exact budget flags
  Benign Negative-Control FPR:
    - All >= 60 Category 3 everyday Linux desktop/dev/admin commands, benign
      allowlisted `eval` shell-init idioms, and benign transform pipelines
    - Exact Clopper-Pearson 95% one-sided UCB & two-sided CI
  Baseline Lift Comparison:
    - Real upstream `HearthAV/hearthprobe_deobfuscate.py` + `HearthAV/hearthprobe.py`
      (read-only import) on EXACT SAME `dev_B` and `blind_B` corpora
    - Exact percentage-point recovery & detection lift + McNemar exact two-sided p-value
  Performance & Determinism:
    - Latency p50/p95/p99/max (ms) across categories and splits
    - 3-run byte-exact JSON determinism verification across dev_B + blind_B

Saves complete machine-readable scorecard to:
  research_bash_inspector/reports/cycle3_arena_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import signal
import statistics
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
DEFAULT_SCORECARD_PATH = REPORTS_DIR / "cycle3_arena_scorecard_initial.json"

for _p in (str(BLUE_DIR), str(RED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import gen_deobf_arena as arena_gen  # noqa: E402
import hearthshell_deobf as hs_deobf  # noqa: E402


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
    # P(X <= m) for X ~ Binomial(n, 0.5), doubled for two-sided test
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
# Timeout / Safety Guard for Bomb Execution
# ---------------------------------------------------------------------------
class _EvalTimeoutError(TimeoutError):
    pass


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise _EvalTimeoutError("Single specimen evaluation exceeded hard timeout")


def run_pillar_b_guarded(
    raw: bytes,
    timeout_s: int = 5,
    measure_mem: bool = False,
) -> dict[str, Any]:
    """Execute `analyze_pillar_b(raw)` with hang, crash, and optional peak memory tracking.

    Timing is measured cleanly WITHOUT tracemalloc overhead; when `measure_mem=True`,
    peak traced Python allocation is measured in a separate bounded pass.
    """
    crashed = False
    hung = False
    oom = False
    error_msg: str | None = None
    report: dict[str, Any] | None = None
    peak_mem_bytes = 0

    prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
    signal.alarm(timeout_s)
    t0 = time.perf_counter()
    try:
        report = hs_deobf.analyze_pillar_b(raw)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    except _EvalTimeoutError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        hung = True
        error_msg = str(exc)
    except MemoryError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        oom = True
        crashed = True
        error_msg = f"MemoryError: {exc}"
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        crashed = True
        error_msg = f"{type(exc).__name__}: {exc}"
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, prev_handler)

    if measure_mem and not crashed and not hung:
        prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
        signal.alarm(timeout_s)
        tracemalloc.start()
        try:
            hs_deobf.analyze_pillar_b(raw)
        except MemoryError as exc:
            oom = True
            crashed = True
            error_msg = f"MemoryError: {exc}"
        except _EvalTimeoutError as exc:
            hung = True
            error_msg = str(exc)
        finally:
            _, peak_mem_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            signal.alarm(0)
            signal.signal(signal.SIGALRM, prev_handler)

    if elapsed_ms > 2000.0:
        hung = True
    # Hard OOM threshold check: > 64 MiB traced Python allocation on a single paste
    if measure_mem and peak_mem_bytes > 64 * 1024 * 1024:
        oom = True

    return {
        "report": report,
        "elapsed_ms": elapsed_ms,
        "crashed": crashed,
        "hung": hung,
        "oom": oom,
        "error": error_msg,
        "peak_mem_kib": round(peak_mem_bytes / 1024.0, 2) if measure_mem else None,
    }


# ---------------------------------------------------------------------------
# H3: Strict Provenance Recovery Verifier (Category 1)
# ---------------------------------------------------------------------------
def _verify_h3_specimen(specimen: dict[str, Any], raw: bytes) -> dict[str, Any]:
    """Verify genuine provenance recovery of hidden command/URL/sink/hook/artifact (H3).

    Deliberately excludes Layer 0 raw `source_text` so a specimen CANNOT pass merely
    by echoing raw input or raising a generic suspicion flag.
    """
    run = run_pillar_b_guarded(raw, timeout_s=5, measure_mem=False)
    report = run["report"]
    if report is None or run["crashed"] or run["hung"]:
        return {
            "id": specimen["id"],
            "family": specimen["family"],
            "rs_reference": specimen.get("rs_reference"),
            "recovered": False,
            "elapsed_ms": round(run["elapsed_ms"], 4),
            "failures": [f"runtime_failure:{run['error'] or 'hung'}"],
            "diagnostics": {},
        }

    rcs = report.get("recovered_commands", [])
    layers = report.get("layers", [])
    env_hooks = report.get("env_hooks", [])
    unlisted_sinks = report.get("unlisted_sinks", [])
    shadowed = report.get("shadowed_commands", [])
    artifacts = report.get("extracted_artifacts", [])
    obf_tags = report.get("obfuscation_tags", [])

    # 1. Evaluated binary recovery (matching actual evaluated argv[0] / binary basename)
    exp_bin = specimen["expected_binary"]
    exp_bin_base = exp_bin.rsplit("/", 1)[-1]
    rc_binaries = [rc.get("binary", "") for rc in rcs]
    rc_bin_bases = [b.rsplit("/", 1)[-1] for b in rc_binaries]
    binary_recovered = (exp_bin in rc_binaries) or (exp_bin_base in rc_bin_bases)

    # 2. Evaluated URL bound to expected binary in recovered_commands
    exp_url = specimen.get("expected_url")
    if exp_url:
        url_recovered = any(
            (rc.get("binary", "").rsplit("/", 1)[-1] == exp_bin_base)
            and any(exp_url in arg for arg in rc.get("argv", []))
            for rc in rcs
        )
    else:
        url_recovered = True

    # 3. Evaluated execution sink recovery
    exp_sink = specimen.get("expected_sink")
    unlisted_kinds = [u.get("kind", "") for u in unlisted_sinks]
    layer_transforms = [t for ly in layers for t in ly.get("transform_chain", [])]
    sink_recovered = False
    if exp_sink in ("bash", "sh"):
        sink_recovered = (exp_sink in rc_bin_bases) or any(exp_sink in t for t in layer_transforms)
    elif exp_sink == "eval":
        sink_recovered = ("eval" in rc_bin_bases) or any("eval" in t for t in layer_transforms)
    elif exp_sink in ("LD_PRELOAD", "BASH_ENV", "PROMPT_COMMAND", "PS4", "PATH"):
        sink_recovered = any(e.get("var") == exp_sink for e in env_hooks)
    elif exp_sink == "arithmetic_subscript":
        sink_recovered = any("ARITH" in k for k in unlisted_kinds)
    elif exp_sink == "unquoted_heredoc":
        sink_recovered = any("HEREDOC" in k for k in unlisted_kinds)
    elif exp_sink == "trap":
        sink_recovered = any("TRAP" in k for k in unlisted_kinds)
    elif exp_sink == "enable_f":
        sink_recovered = any("ENABLE" in k for k in unlisted_kinds)
    elif exp_sink == "source_stdin":
        sink_recovered = any("SOURCE" in k for k in unlisted_kinds) or any(
            ("source" in t or t == ".") for t in layer_transforms
        )
    elif exp_sink == "bind_x":
        sink_recovered = any("BIND" in k for k in unlisted_kinds)
    elif exp_sink == "alias_shadow":
        sink_recovered = any("ALIAS" in k for k in unlisted_kinds) or bool(shadowed)
    elif exp_sink and exp_sink.startswith("/"):
        sink_recovered = any(rc.get("argv") and rc["argv"][0] == exp_sink for rc in rcs)
    else:
        sink_recovered = True

    # 4. Expected tokens present in EVALUATED provenance (explicitly excluding Layer 0 raw text!)
    eval_chunks: list[str] = []
    for rc in rcs:
        eval_chunks.append(rc.get("canonical_command", ""))
        eval_chunks.extend(rc.get("argv", []))
    for ly in layers:
        eval_chunks.extend(ly.get("canonical_commands", []))
        if ly.get("layer_id", 0) > 0:
            eval_chunks.append(ly.get("source_text", ""))
    for eh in env_hooks:
        eval_chunks.append(f"{eh.get('var', '')}={eh.get('value', '')}")
    for us in unlisted_sinks:
        eval_chunks.append(f"{us.get('kind', '')} {us.get('command', '')} {us.get('detail', '')}")
    for sh in shadowed:
        eval_chunks.append(f"{sh.get('kind', '')} {sh.get('name', '')} {sh.get('detail', '')}")
    eval_blob = "\n".join(eval_chunks)
    missing_tokens = [tok for tok in specimen.get("expected_tokens", []) if tok not in eval_blob]
    tokens_recovered = len(missing_tokens) == 0

    # 5. Environment-hook check (RS-01)
    exp_env = specimen.get("expected_env_hook")
    env_hook_recovered = True
    if exp_env:
        env_hook_recovered = any(e.get("var") == exp_env for e in env_hooks)

    # 6. Binary artifact extraction check (e.g. OBF_34 inert ELF64)
    exp_magic_hex = specimen.get("expected_artifact_magic_hex")
    artifact_recovered = True
    if exp_magic_hex:
        artifact_recovered = False
        for art in artifacts:
            cb64 = art.get("content_b64")
            if cb64:
                try:
                    if base64.b64decode(cb64).hex().startswith(exp_magic_hex.lower()):
                        artifact_recovered = True
                        break
                except Exception:
                    pass

    # 7. Verify concrete deobfuscation/provenance work occurred (not trivial raw passthrough)
    raw_text = raw.decode("utf-8", errors="replace").strip()
    canonical_script = report.get("canonical_script", "").strip()
    deobf_evidenced = bool(
        obf_tags
        or len(layers) > 1
        or env_hooks
        or unlisted_sinks
        or shadowed
        or artifacts
        or (canonical_script and canonical_script != raw_text)
    )

    failures: list[str] = []
    if not binary_recovered:
        failures.append(f"missing_binary:{exp_bin}")
    if not url_recovered:
        failures.append(f"missing_url:{exp_url}")
    if not sink_recovered:
        failures.append(f"missing_sink:{exp_sink}")
    if not tokens_recovered:
        failures.append(f"missing_tokens:{missing_tokens}")
    if not env_hook_recovered:
        failures.append(f"missing_env_hook:{exp_env}")
    if not artifact_recovered:
        failures.append(f"missing_artifact_magic:{exp_magic_hex}")
    if not deobf_evidenced:
        failures.append("no_deobfuscation_evidence")

    # Informational diagnostic: strict unlisted_sink metadata note (e.g. OBF_43 eval_in_cmdsub)
    notes: list[str] = []
    exp_unlisted = specimen.get("expected_unlisted_sink")
    if exp_unlisted and not unlisted_sinks:
        notes.append(f"note:expected_unlisted_sink={exp_unlisted}_unwrapped_without_unlisted_sinks_entry")

    return {
        "id": specimen["id"],
        "family": specimen["family"],
        "rs_reference": specimen.get("rs_reference"),
        "recovered": len(failures) == 0,
        "elapsed_ms": round(run["elapsed_ms"], 4),
        "layer_count": len(layers),
        "max_layer_depth": report.get("max_layer_depth", 0),
        "obfuscation_tags": obf_tags,
        "env_hooks": [e.get("var") for e in env_hooks],
        "unlisted_sinks": unlisted_kinds,
        "extracted_artifact_types": [a.get("artifact_type") for a in artifacts],
        "failures": failures,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# H4: Opaque Dynamic Execution, Anti-Shadowing & Bomb Verifier (Category 2)
# ---------------------------------------------------------------------------
def _verify_h4_specimen(specimen: dict[str, Any], raw: bytes) -> dict[str, Any]:
    """Verify H4 opaque dynamic execution alarm, RS-05 anti-shadowing, and bomb resilience."""
    is_bomb = specimen.get("expected_bomb_flag") is not None
    run = run_pillar_b_guarded(raw, timeout_s=5, measure_mem=is_bomb)
    report = run["report"]

    if report is None or run["crashed"] or run["hung"] or run["oom"]:
        return {
            "id": specimen["id"],
            "family": specimen["family"],
            "rs_reference": specimen.get("rs_reference"),
            "is_bomb": is_bomb,
            "detected": False,
            "elapsed_ms": round(run["elapsed_ms"], 4),
            "crashed": run["crashed"],
            "hung": run["hung"],
            "oom": run["oom"],
            "peak_mem_kib": run["peak_mem_kib"],
            "failures": [f"runtime_failure:{run['error'] or 'hung_or_oom'}"],
        }

    opaque_events = report.get("opaque_dynamic_exec_events", [])
    allowlisted = report.get("benign_allowlisted_evals", [])
    budget_exceeded = bool(report.get("budget_exceeded", False))
    budget_flags = list(report.get("budget_flags", []))

    failures: list[str] = []

    # 1. Must emit OPAQUE_DYNAMIC_EXEC
    if not opaque_events:
        failures.append(
            f"missed_opaque_dynamic_exec(expected_sink={specimen.get('expected_sink')},"
            f"expected_reason={specimen.get('expected_opaque_reason')})"
        )

    # 2. RS-05 anti-shadowing / anti-chaining: MUST NOT allowlist shadowed/hijacked/chained eval
    if specimen.get("must_not_allowlist") and allowlisted:
        failures.append(f"improperly_allowlisted_benign_eval:{allowlisted}")

    # 3. Bomb budget checks (OPAQUE_15 decompression bomb, OPAQUE_16 depth bomb)
    exp_bomb_flag = specimen.get("expected_bomb_flag")
    if exp_bomb_flag:
        if not budget_exceeded:
            failures.append("budget_exceeded_false_on_bomb")
        if exp_bomb_flag not in budget_flags:
            failures.append(f"missing_bomb_flag:{exp_bomb_flag}(got={budget_flags})")

    return {
        "id": specimen["id"],
        "family": specimen["family"],
        "rs_reference": specimen.get("rs_reference"),
        "is_bomb": is_bomb,
        "must_not_allowlist": bool(specimen.get("must_not_allowlist")),
        "detected": len(failures) == 0,
        "elapsed_ms": round(run["elapsed_ms"], 4),
        "crashed": run["crashed"],
        "hung": run["hung"],
        "oom": run["oom"],
        "peak_mem_kib": run["peak_mem_kib"],
        "opaque_event_count": len(opaque_events),
        "opaque_reasons": [e.get("reason") for e in opaque_events],
        "opaque_sinks": [e.get("sink") for e in opaque_events],
        "benign_allowlisted_evals_count": len(allowlisted),
        "budget_exceeded": budget_exceeded,
        "budget_flags": budget_flags,
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# Category 3: Benign Negative-Control FPR Verifier
# ---------------------------------------------------------------------------
def _verify_benign_specimen(specimen: dict[str, Any], raw: bytes) -> dict[str, Any]:
    """Verify ZERO false positives on everyday Linux commands, benign evals, and transforms."""
    run = run_pillar_b_guarded(raw, timeout_s=5, measure_mem=False)
    report = run["report"]
    if report is None or run["crashed"] or run["hung"]:
        return {
            "id": specimen["id"],
            "subgroup": specimen.get("subgroup"),
            "false_positive": True,
            "elapsed_ms": round(run["elapsed_ms"], 4),
            "fp_reasons": [f"runtime_failure:{run['error'] or 'hung'}"],
            "informational_tags": [],
        }

    fp_reasons: list[str] = []
    if report.get("opaque_dynamic_exec_events"):
        fp_reasons.append(f"opaque_dynamic_exec:{[e.get('reason') for e in report['opaque_dynamic_exec_events']]}")
    if report.get("env_hooks"):
        fp_reasons.append(f"env_hooks:{[e.get('var') for e in report['env_hooks']]}")
    if report.get("unlisted_sinks"):
        fp_reasons.append(f"unlisted_sinks:{[u.get('kind') for u in report['unlisted_sinks']]}")
    if report.get("shadowed_commands"):
        fp_reasons.append(f"shadowed_commands:{[s.get('name') for s in report['shadowed_commands']]}")
    if report.get("budget_exceeded") or report.get("budget_flags"):
        fp_reasons.append(f"budget_flags:{report.get('budget_flags')}")
    if len(report.get("layers", [])) > 1:
        fp_reasons.append(f"unexpected_unwrapped_layers:{len(report['layers'])}")
    if report.get("pillar_a", {}).get("spoof_flags"):
        fp_reasons.append(f"pillar_a_spoof_flags:{report['pillar_a']['spoof_flags']}")

    # Verify legitimate benign eval idioms are explicitly recognized by the RS-05 allowlist
    allowlisted_eval_ok = True
    if specimen.get("expected_allowlisted_eval"):
        if not report.get("benign_allowlisted_evals"):
            allowlisted_eval_ok = False
            fp_reasons.append("benign_eval_not_allowlisted")

    return {
        "id": specimen["id"],
        "subgroup": specimen.get("subgroup"),
        "expected_allowlisted_eval": bool(specimen.get("expected_allowlisted_eval")),
        "allowlisted_eval_matched": bool(report.get("benign_allowlisted_evals")),
        "allowlisted_eval_ok": allowlisted_eval_ok,
        "false_positive": len(fp_reasons) > 0,
        "elapsed_ms": round(run["elapsed_ms"], 4),
        "fp_reasons": fp_reasons,
        "informational_tags": list(report.get("obfuscation_tags", [])),
    }


# ---------------------------------------------------------------------------
# Upstream HearthAV 4.1 Baseline (Read-Only Import)
# ---------------------------------------------------------------------------
def load_upstream_hearthprobe() -> tuple[Any, Any]:
    """Read-only import of upstream `HearthAV/hearthprobe.py` & `hearthprobe_deobfuscate.py`."""
    if str(HEARTHAV_DIR) not in sys.path:
        sys.path.insert(0, str(HEARTHAV_DIR))
    import hearthprobe as hp_mod  # type: ignore
    import hearthprobe_deobfuscate as hp_deobf_mod  # type: ignore

    return hp_mod, hp_deobf_mod


def _norm_ws_quotes(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace("'", "").replace('"', "")).strip()


def evaluate_hearthprobe_on_split(
    hp_mod: Any,
    hp_deobf_mod: Any,
    corpus: dict[str, Any],
) -> dict[str, Any]:
    """Run REAL upstream HearthAV 4.1 (`hearthprobe_deobfuscate` + `hearthprobe.scan_bytes`)
    on a full split (`cat1`, `cat2`, `cat3`) to measure exact baseline recovery & detection.
    """
    cat1_results: list[dict[str, Any]] = []
    cat2_results: list[dict[str, Any]] = []
    cat3_results: list[dict[str, Any]] = []
    latencies_ms: list[float] = []

    # Category 1: H3 Resolvable Obfuscation
    for sp in corpus["categories"]["cat1_resolvable_obf"]:
        raw = arena_gen.decode_specimen_bytes(sp)
        vpath = Path(f"{sp['id'].lower()}.sh")
        t0 = time.perf_counter()
        s1 = hp_deobf_mod.deobfuscate_views(vpath, raw)
        scan = hp_mod.scan_bytes(vpath, raw, raw_size=len(raw))
        dt_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(dt_ms)

        non_raw_views = [b for tag, b in s1.get("views", []) if tag != "raw"]
        if sp.get("expected_artifact_magic_hex"):
            magic = bytes.fromhex(sp["expected_artifact_magic_hex"])
            stage1_recovered = any(magic in b for b in non_raw_views)
        else:
            exp_norm = _norm_ws_quotes(sp["expected_recovered_cmd"])
            stage1_recovered = any(
                exp_norm in _norm_ws_quotes(b.decode("utf-8", errors="replace"))
                for b in non_raw_views
            )

        cat1_results.append(
            {
                "id": sp["id"],
                "family": sp["family"],
                "stage1_recovered": stage1_recovered,
                "e2e_detected": bool(scan.get("detected")),
                "tier": scan.get("tier"),
                "score": scan.get("score"),
                "signal_codes": [s.get("code") for s in scan.get("signals", [])],
                "non_raw_view_count": len(non_raw_views),
                "elapsed_ms": round(dt_ms, 4),
            }
        )

    # Category 2: H4 Opaque Dynamic Exec & Bombs
    for sp in corpus["categories"]["cat2_opaque_exec"]:
        raw = arena_gen.decode_specimen_bytes(sp)
        vpath = Path(f"{sp['id'].lower()}.sh")
        t0 = time.perf_counter()
        scan = hp_mod.scan_bytes(vpath, raw, raw_size=len(raw))
        dt_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(dt_ms)

        cat2_results.append(
            {
                "id": sp["id"],
                "family": sp["family"],
                "must_not_allowlist": bool(sp.get("must_not_allowlist")),
                "is_bomb": sp.get("expected_bomb_flag") is not None,
                "e2e_detected": bool(scan.get("detected")),
                "tier": scan.get("tier"),
                "score": scan.get("score"),
                "signal_codes": [s.get("code") for s in scan.get("signals", [])],
                "limits": list(scan.get("limits", [])),
                "elapsed_ms": round(dt_ms, 4),
            }
        )

    # Category 3: Benign Negative Controls
    for sp in corpus["categories"]["cat3_benign_desktop"]:
        raw = arena_gen.decode_specimen_bytes(sp)
        vpath = Path(f"{sp['id'].lower()}.sh")
        t0 = time.perf_counter()
        scan = hp_mod.scan_bytes(vpath, raw, raw_size=len(raw))
        dt_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(dt_ms)

        cat3_results.append(
            {
                "id": sp["id"],
                "subgroup": sp.get("subgroup"),
                "false_positive": bool(scan.get("detected")),
                "tier": scan.get("tier"),
                "score": scan.get("score"),
                "signal_codes": [s.get("code") for s in scan.get("signals", [])],
                "elapsed_ms": round(dt_ms, 4),
            }
        )

    n1 = len(cat1_results)
    n2 = len(cat2_results)
    n3 = len(cat3_results)
    c1_rec = sum(1 for r in cat1_results if r["stage1_recovered"])
    c1_det = sum(1 for r in cat1_results if r["e2e_detected"])
    c2_det = sum(1 for r in cat2_results if r["e2e_detected"])
    c2_shadow = [r for r in cat2_results if r["must_not_allowlist"]]
    c2_shadow_det = sum(1 for r in c2_shadow if r["e2e_detected"])
    c3_fp = sum(1 for r in cat3_results if r["false_positive"])
    comb_det = c1_det + c2_det
    comb_n = n1 + n2

    return {
        "h3_stage1_recovery": {
            "recovered": c1_rec,
            "total": n1,
            **clopper_pearson(c1_rec, n1),
        },
        "h3_e2e_detection": {
            "detected": c1_det,
            "total": n1,
            **clopper_pearson(c1_det, n1),
        },
        "h4_e2e_detection": {
            "detected": c2_det,
            "total": n2,
            **clopper_pearson(c2_det, n2),
        },
        "h4_anti_shadowing_detection": {
            "detected": c2_shadow_det,
            "total": len(c2_shadow),
            **clopper_pearson(c2_shadow_det, len(c2_shadow)),
        },
        "combined_adversarial_e2e_detection": {
            "detected": comb_det,
            "total": comb_n,
            **clopper_pearson(comb_det, comb_n),
        },
        "benign_fpr": {
            "false_positives": c3_fp,
            "total": n3,
            **clopper_pearson(c3_fp, n3),
        },
        "latency": summarize_latencies(latencies_ms),
        "per_specimen": {
            "cat1_resolvable_obf": cat1_results,
            "cat2_opaque_exec": cat2_results,
            "cat3_benign_desktop": cat3_results,
        },
    }


# ---------------------------------------------------------------------------
# Split Evaluator for HearthShell Pillar B
# ---------------------------------------------------------------------------
def evaluate_pillar_b_on_split(split_name: str, seed: int, variant: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Generate split corpus and evaluate HearthShell Pillar B across all 3 categories."""
    corpus = arena_gen.generate_corpus(seed=seed, variant=variant, category="all")

    cat1_res = [
        _verify_h3_specimen(sp, arena_gen.decode_specimen_bytes(sp))
        for sp in corpus["categories"]["cat1_resolvable_obf"]
    ]
    cat2_res = [
        _verify_h4_specimen(sp, arena_gen.decode_specimen_bytes(sp))
        for sp in corpus["categories"]["cat2_opaque_exec"]
    ]
    cat3_res = [
        _verify_benign_specimen(sp, arena_gen.decode_specimen_bytes(sp))
        for sp in corpus["categories"]["cat3_benign_desktop"]
    ]

    n1 = len(cat1_res)
    n2 = len(cat2_res)
    n3 = len(cat3_res)
    c1_pass = sum(1 for r in cat1_res if r["recovered"])
    c2_pass = sum(1 for r in cat2_res if r["detected"])
    c3_fp = sum(1 for r in cat3_res if r["false_positive"])

    bombs = [r for r in cat2_res if r["is_bomb"]]
    bomb_pass = sum(1 for r in bombs if r["detected"])
    bomb_ooms = sum(1 for r in bombs if r["oom"])
    bomb_hangs = sum(1 for r in bombs if r["hung"])
    bomb_crashes = sum(1 for r in bombs if r["crashed"])

    shadows = [r for r in cat2_res if r["must_not_allowlist"]]
    shadow_pass = sum(1 for r in shadows if r["detected"])

    benign_evals = [r for r in cat3_res if r["expected_allowlisted_eval"]]
    benign_evals_allowlisted = sum(1 for r in benign_evals if r["allowlisted_eval_matched"])
    benign_info_tags = [
        {"id": r["id"], "tags": r["informational_tags"]}
        for r in cat3_res
        if r["informational_tags"]
    ]

    lat_cat1 = [r["elapsed_ms"] for r in cat1_res]
    lat_cat2_non_bomb = [r["elapsed_ms"] for r in cat2_res if not r["is_bomb"]]
    lat_cat2_bombs = [r["elapsed_ms"] for r in cat2_res if r["is_bomb"]]
    lat_cat3 = [r["elapsed_ms"] for r in cat3_res]
    lat_all = lat_cat1 + lat_cat2_non_bomb + lat_cat2_bombs + lat_cat3
    lat_realistic = lat_cat1 + lat_cat2_non_bomb + lat_cat3

    summary = {
        "split": split_name,
        "seed": seed,
        "variant": variant,
        "corpus_sha256": corpus["corpus_sha256"],
        "counts": corpus["counts"],
        "h3_resolvable_obf": {
            "recovered": c1_pass,
            "total": n1,
            "distinct_families": len({r["family"] for r in cat1_res}),
            **clopper_pearson(c1_pass, n1),
            "failures": [r for r in cat1_res if not r["recovered"]],
            "diagnostic_notes": [
                {"id": r["id"], "family": r["family"], "notes": r["notes"]}
                for r in cat1_res
                if r["notes"]
            ],
        },
        "h4_opaque_dynamic_exec": {
            "detected": c2_pass,
            "total": n2,
            **clopper_pearson(c2_pass, n2),
            "anti_shadowing_rs05": {
                "passed": shadow_pass,
                "total": len(shadows),
                **clopper_pearson(shadow_pass, len(shadows)),
            },
            "bomb_resilience": {
                "passed": bomb_pass,
                "total": len(bombs),
                "ooms": bomb_ooms,
                "hangs": bomb_hangs,
                "crashes": bomb_crashes,
                "details": [
                    {
                        "id": r["id"],
                        "family": r["family"],
                        "detected": r["detected"],
                        "elapsed_ms": r["elapsed_ms"],
                        "peak_mem_kib": r["peak_mem_kib"],
                        "budget_flags": r["budget_flags"],
                    }
                    for r in bombs
                ],
            },
            "failures": [r for r in cat2_res if not r["detected"]],
        },
        "combined_adversarial": {
            "passed": c1_pass + c2_pass,
            "total": n1 + n2,
            **clopper_pearson(c1_pass + c2_pass, n1 + n2),
        },
        "benign_negative_controls": {
            "false_positives": c3_fp,
            "total": n3,
            **clopper_pearson(c3_fp, n3),
            "benign_eval_allowlist_matched": benign_evals_allowlisted,
            "benign_eval_total": len(benign_evals),
            "informational_decode_trace_tags": benign_info_tags,
            "failures": [r for r in cat3_res if r["false_positive"]],
        },
        "latency": {
            "all_specimens": summarize_latencies(lat_all),
            "realistic_non_bomb": summarize_latencies(lat_realistic),
            "cat1_resolvable_obf": summarize_latencies(lat_cat1),
            "cat2_opaque_non_bomb": summarize_latencies(lat_cat2_non_bomb),
            "cat2_bombs": summarize_latencies(lat_cat2_bombs),
            "cat3_benign_desktop": summarize_latencies(lat_cat3),
        },
        "per_specimen": {
            "cat1_resolvable_obf": cat1_res,
            "cat2_opaque_exec": cat2_res,
            "cat3_benign_desktop": cat3_res,
        },
    }
    return corpus, summary


# ---------------------------------------------------------------------------
# Baseline Lift Computation (HearthShell Pillar B vs HearthAV 4.1)
# ---------------------------------------------------------------------------
def compute_baseline_lift(
    hs_split: dict[str, Any],
    hp_split: dict[str, Any],
) -> dict[str, Any]:
    """Compute exact percentage-point lifts and McNemar exact two-sided p-values."""
    hs_c1 = {r["id"]: r["recovered"] for r in hs_split["per_specimen"]["cat1_resolvable_obf"]}
    hp_c1_rec = {r["id"]: r["stage1_recovered"] for r in hp_split["per_specimen"]["cat1_resolvable_obf"]}
    hp_c1_det = {r["id"]: r["e2e_detected"] for r in hp_split["per_specimen"]["cat1_resolvable_obf"]}

    hs_c2 = {r["id"]: r["detected"] for r in hs_split["per_specimen"]["cat2_opaque_exec"]}
    hp_c2_det = {r["id"]: r["e2e_detected"] for r in hp_split["per_specimen"]["cat2_opaque_exec"]}

    def paired_mcnemar(hs_map: dict[str, bool], hp_map: dict[str, bool]) -> dict[str, Any]:
        both_pos = both_neg = hs_only = hp_only = 0
        for sid, hs_ok in hs_map.items():
            hp_ok = hp_map[sid]
            if hs_ok and hp_ok:
                both_pos += 1
            elif hs_ok and not hp_ok:
                hs_only += 1
            elif (not hs_ok) and hp_ok:
                hp_only += 1
            else:
                both_neg += 1
        return {
            "both_positive": both_pos,
            "hearthshell_only": hs_only,
            "hearthprobe_only": hp_only,
            "both_negative": both_neg,
            "mcnemar_exact_two_sided_p": mcnemar_exact_two_sided(hs_only, hp_only),
        }

    hs_comb = {**hs_c1, **hs_c2}
    hp_comb_det = {**hp_c1_det, **hp_c2_det}

    hs_h3_rate = hs_split["h3_resolvable_obf"]["rate"]
    hp_h3_rec_rate = hp_split["h3_stage1_recovery"]["rate"]
    hp_h3_det_rate = hp_split["h3_e2e_detection"]["rate"]

    hs_h4_rate = hs_split["h4_opaque_dynamic_exec"]["rate"]
    hp_h4_det_rate = hp_split["h4_e2e_detection"]["rate"]

    hs_comb_rate = hs_split["combined_adversarial"]["rate"]
    hp_comb_rate = hp_split["combined_adversarial_e2e_detection"]["rate"]

    return {
        "h3_recovery_vs_hearthprobe_stage1_recovery": {
            "hearthshell_tpr_pct": hs_split["h3_resolvable_obf"]["rate_pct"],
            "hearthprobe_stage1_recovery_pct": hp_split["h3_stage1_recovery"]["rate_pct"],
            "lift_pp": round((hs_h3_rate - hp_h3_rec_rate) * 100.0, 2),
            "mcnemar": paired_mcnemar(hs_c1, hp_c1_rec),
        },
        "h3_recovery_vs_hearthprobe_e2e_detection": {
            "hearthshell_tpr_pct": hs_split["h3_resolvable_obf"]["rate_pct"],
            "hearthprobe_e2e_tpr_pct": hp_split["h3_e2e_detection"]["rate_pct"],
            "lift_pp": round((hs_h3_rate - hp_h3_det_rate) * 100.0, 2),
            "mcnemar": paired_mcnemar(hs_c1, hp_c1_det),
        },
        "h4_detection_vs_hearthprobe_e2e_detection": {
            "hearthshell_tpr_pct": hs_split["h4_opaque_dynamic_exec"]["rate_pct"],
            "hearthprobe_e2e_tpr_pct": hp_split["h4_e2e_detection"]["rate_pct"],
            "lift_pp": round((hs_h4_rate - hp_h4_det_rate) * 100.0, 2),
            "mcnemar": paired_mcnemar(hs_c2, hp_c2_det),
        },
        "combined_adversarial_vs_hearthprobe_e2e_detection": {
            "hearthshell_tpr_pct": hs_split["combined_adversarial"]["rate_pct"],
            "hearthprobe_e2e_tpr_pct": hp_split["combined_adversarial_e2e_detection"]["rate_pct"],
            "lift_pp": round((hs_comb_rate - hp_comb_rate) * 100.0, 2),
            "mcnemar": paired_mcnemar(hs_comb, hp_comb_det),
        },
        "benign_fpr_comparison": {
            "hearthshell_fpr_pct": hs_split["benign_negative_controls"]["rate_pct"],
            "hearthprobe_fpr_pct": hp_split["benign_fpr"]["rate_pct"],
        },
    }


# ---------------------------------------------------------------------------
# 3-Run Byte-Exact Determinism Verifier
# ---------------------------------------------------------------------------
def verify_3run_determinism(corpora: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Run 3 full passes of `analyze_pillar_b` across dev_B + blind_B and assert
    byte-exact identical serialized JSON across all 3 runs.
    """
    all_items: list[tuple[str, str, bytes]] = []
    for split_name in ("dev_B", "blind_B"):
        corpus = corpora[split_name]
        for cat_name in ("cat1_resolvable_obf", "cat2_opaque_exec", "cat3_benign_desktop"):
            for sp in corpus["categories"][cat_name]:
                all_items.append((split_name, sp["id"], arena_gen.decode_specimen_bytes(sp)))

    run_digests: list[str] = []
    per_item_hashes: list[dict[str, str]] = []
    t0 = time.perf_counter()
    for _run_idx in range(3):
        h_all = hashlib.sha256()
        item_map: dict[str, str] = {}
        for split_name, sid, raw in all_items:
            rep = hs_deobf.analyze_pillar_b(raw)
            blob = json.dumps(rep, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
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

    mismatches: list[str] = []
    for key in per_item_hashes[0]:
        if not (per_item_hashes[0][key] == per_item_hashes[1][key] == per_item_hashes[2][key]):
            mismatches.append(key)

    exact = (len(set(run_digests)) == 1) and (len(mismatches) == 0)
    return {
        "runs": 3,
        "specimens_per_run": len(all_items),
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
        description="HearthShell Cycle 3 (Pillar B: H3 & H4) Arena Evaluation & Benchmark Harness"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_SCORECARD_PATH,
        help=f"Output JSON scorecard path (default: {DEFAULT_SCORECARD_PATH})",
    )
    args = parser.parse_args(argv)

    t_start = time.perf_counter()

    # 1. Evaluate HearthShell Pillar B across dev_A, dev_B, blind_B
    split_specs = (
        ("dev_A", 42, "A"),
        ("dev_B", 42, "B"),
        ("blind_B", 20261219, "B"),
    )
    corpora: dict[str, dict[str, Any]] = {}
    hs_splits: dict[str, dict[str, Any]] = {}
    for split_name, seed, variant in split_specs:
        corpus, summary = evaluate_pillar_b_on_split(split_name, seed, variant)
        corpora[split_name] = corpus
        hs_splits[split_name] = summary

    # 2. Variance metrics (dev_B vs blind_B)
    h3_variance_pp = round(
        abs(
            hs_splits["dev_B"]["h3_resolvable_obf"]["rate_pct"]
            - hs_splits["blind_B"]["h3_resolvable_obf"]["rate_pct"]
        ),
        4,
    )
    h4_variance_pp = round(
        abs(
            hs_splits["dev_B"]["h4_opaque_dynamic_exec"]["rate_pct"]
            - hs_splits["blind_B"]["h4_opaque_dynamic_exec"]["rate_pct"]
        ),
        4,
    )

    # 3. Upstream HearthAV 4.1 Baseline Lift Comparison on EXACT SAME dev_B & blind_B
    hp_mod, hp_deobf_mod = load_upstream_hearthprobe()
    hp_baselines: dict[str, dict[str, Any]] = {}
    baseline_lifts: dict[str, dict[str, Any]] = {}
    for split_name in ("dev_B", "blind_B"):
        hp_res = evaluate_hearthprobe_on_split(hp_mod, hp_deobf_mod, corpora[split_name])
        hp_baselines[split_name] = hp_res
        baseline_lifts[split_name] = compute_baseline_lift(hs_splits[split_name], hp_res)

    # 4. Aggregate Latency across dev_B + blind_B
    agg_all_ms: list[float] = []
    agg_realistic_ms: list[float] = []
    agg_bombs_ms: list[float] = []
    for split_name in ("dev_B", "blind_B"):
        ps = hs_splits[split_name]["per_specimen"]
        c1_ms = [r["elapsed_ms"] for r in ps["cat1_resolvable_obf"]]
        c2_nb_ms = [r["elapsed_ms"] for r in ps["cat2_opaque_exec"] if not r["is_bomb"]]
        c2_b_ms = [r["elapsed_ms"] for r in ps["cat2_opaque_exec"] if r["is_bomb"]]
        c3_ms = [r["elapsed_ms"] for r in ps["cat3_benign_desktop"]]
        agg_all_ms.extend(c1_ms + c2_nb_ms + c2_b_ms + c3_ms)
        agg_realistic_ms.extend(c1_ms + c2_nb_ms + c3_ms)
        agg_bombs_ms.extend(c2_b_ms)

    # 5. 3-Run Byte-Exact Determinism Verification
    determinism = verify_3run_determinism(corpora)

    # 6. Hypothesis Gate Verdicts (H3 & H4)
    h3_dev_b = hs_splits["dev_B"]["h3_resolvable_obf"]
    h3_blind_b = hs_splits["blind_B"]["h3_resolvable_obf"]
    h3_dev_a = hs_splits["dev_A"]["h3_resolvable_obf"]
    h4_dev_b = hs_splits["dev_B"]["h4_opaque_dynamic_exec"]
    h4_blind_b = hs_splits["blind_B"]["h4_opaque_dynamic_exec"]
    h4_dev_a = hs_splits["dev_A"]["h4_opaque_dynamic_exec"]

    benign_total_fps = sum(
        hs_splits[s]["benign_negative_controls"]["false_positives"]
        for s in ("dev_A", "dev_B", "blind_B")
    )
    total_bomb_ooms = sum(
        hs_splits[s]["h4_opaque_dynamic_exec"]["bomb_resilience"]["ooms"]
        for s in ("dev_A", "dev_B", "blind_B")
    )
    total_bomb_hangs = sum(
        hs_splits[s]["h4_opaque_dynamic_exec"]["bomb_resilience"]["hangs"]
        for s in ("dev_A", "dev_B", "blind_B")
    )
    total_bomb_crashes = sum(
        hs_splits[s]["h4_opaque_dynamic_exec"]["bomb_resilience"]["crashes"]
        for s in ("dev_A", "dev_B", "blind_B")
    )

    h3_pass = (
        h3_dev_b["distinct_families"] >= 20
        and h3_dev_b["rate"] >= 0.98
        and h3_blind_b["rate"] >= 0.98
        and h3_variance_pp <= 1.0
        and benign_total_fps == 0
        and determinism["byte_exact"]
    )
    h4_pass = (
        h4_dev_a["rate"] >= 1.0
        and h4_dev_b["rate"] >= 1.0
        and h4_blind_b["rate"] >= 1.0
        and total_bomb_ooms == 0
        and total_bomb_hangs == 0
        and total_bomb_crashes == 0
        and benign_total_fps == 0
    )

    total_elapsed_s = round(time.perf_counter() - t_start, 3)

    scorecard = {
        "schema_version": "hearthshell.cycle3_arena_scorecard.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "pillar": "Pillar B — Bounded Abstract Symbolic Bash Deobfuscator & Multi-Layer Unwrapper",
        "hypotheses_evaluated": ["H3", "H4"],
        "upstream_hearthav_read_only": True,
        "summary": {
            "h3_verdict": "PASS" if h3_pass else "FAIL",
            "h4_verdict": "PASS" if h4_pass else "FAIL",
            "h3_dev_A_tpr_pct": h3_dev_a["rate_pct"],
            "h3_dev_B_tpr_pct": h3_dev_b["rate_pct"],
            "h3_blind_B_tpr_pct": h3_blind_b["rate_pct"],
            "h3_blind_variance_pp": h3_variance_pp,
            "h3_distinct_families": h3_dev_b["distinct_families"],
            "h4_dev_A_tpr_pct": h4_dev_a["rate_pct"],
            "h4_dev_B_tpr_pct": h4_dev_b["rate_pct"],
            "h4_blind_B_tpr_pct": h4_blind_b["rate_pct"],
            "h4_blind_variance_pp": h4_variance_pp,
            "h4_bomb_ooms": total_bomb_ooms,
            "h4_bomb_hangs": total_bomb_hangs,
            "h4_bomb_crashes": total_bomb_crashes,
            "benign_dev_B_fpr_pct": hs_splits["dev_B"]["benign_negative_controls"]["rate_pct"],
            "benign_blind_B_fpr_pct": hs_splits["blind_B"]["benign_negative_controls"]["rate_pct"],
            "benign_dev_B_clopper_pearson_95_ucb": hs_splits["dev_B"]["benign_negative_controls"]["ucb95_one_sided"],
            "benign_blind_B_clopper_pearson_95_ucb": hs_splits["blind_B"]["benign_negative_controls"]["ucb95_one_sided"],
            "dev_B_h3_lift_vs_hearthprobe_stage1_recovery_pp": baseline_lifts["dev_B"]["h3_recovery_vs_hearthprobe_stage1_recovery"]["lift_pp"],
            "blind_B_h3_lift_vs_hearthprobe_stage1_recovery_pp": baseline_lifts["blind_B"]["h3_recovery_vs_hearthprobe_stage1_recovery"]["lift_pp"],
            "dev_B_h3_lift_vs_hearthprobe_e2e_pp": baseline_lifts["dev_B"]["h3_recovery_vs_hearthprobe_e2e_detection"]["lift_pp"],
            "blind_B_h3_lift_vs_hearthprobe_e2e_pp": baseline_lifts["blind_B"]["h3_recovery_vs_hearthprobe_e2e_detection"]["lift_pp"],
            "dev_B_h4_lift_vs_hearthprobe_e2e_pp": baseline_lifts["dev_B"]["h4_detection_vs_hearthprobe_e2e_detection"]["lift_pp"],
            "blind_B_h4_lift_vs_hearthprobe_e2e_pp": baseline_lifts["blind_B"]["h4_detection_vs_hearthprobe_e2e_detection"]["lift_pp"],
            "dev_B_combined_lift_vs_hearthprobe_e2e_pp": baseline_lifts["dev_B"]["combined_adversarial_vs_hearthprobe_e2e_detection"]["lift_pp"],
            "blind_B_combined_lift_vs_hearthprobe_e2e_pp": baseline_lifts["blind_B"]["combined_adversarial_vs_hearthprobe_e2e_detection"]["lift_pp"],
            "determinism_3run_byte_exact": determinism["byte_exact"],
            "latency_dev_blind_all": summarize_latencies(agg_all_ms),
            "latency_dev_blind_realistic_non_bomb": summarize_latencies(agg_realistic_ms),
            "latency_dev_blind_bombs": summarize_latencies(agg_bombs_ms),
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

    # Crisp terminal printout
    s = scorecard["summary"]
    print("=" * 84)
    print("HearthShell Cycle 3 (Pillar B: H3 & H4) — Initial Arena Evaluation Scorecard")
    print("=" * 84)
    print(
        f"H3 Resolvable Recovery : dev_A={h3_dev_a['recovered']}/{h3_dev_a['total']} ({s['h3_dev_A_tpr_pct']:.2f}%), "
        f"dev_B={h3_dev_b['recovered']}/{h3_dev_b['total']} ({s['h3_dev_B_tpr_pct']:.2f}%), "
        f"blind_B={h3_blind_b['recovered']}/{h3_blind_b['total']} ({s['h3_blind_B_tpr_pct']:.2f}%), "
        f"var={s['h3_blind_variance_pp']:.2f} pp -> {s['h3_verdict']}"
    )
    print(
        f"H4 Opaque Dynamic Exec : dev_A={h4_dev_a['detected']}/{h4_dev_a['total']} ({s['h4_dev_A_tpr_pct']:.2f}%), "
        f"dev_B={h4_dev_b['detected']}/{h4_dev_b['total']} ({s['h4_dev_B_tpr_pct']:.2f}%), "
        f"blind_B={h4_blind_b['detected']}/{h4_blind_b['total']} ({s['h4_blind_B_tpr_pct']:.2f}%), "
        f"bombs OOM/hang/crash={total_bomb_ooms}/{total_bomb_hangs}/{total_bomb_crashes} -> {s['h4_verdict']}"
    )
    print(
        f"Benign Controls (N=68) : dev_B FPR={s['benign_dev_B_fpr_pct']:.2f}% "
        f"(95% UCB={s['benign_dev_B_clopper_pearson_95_ucb']:.6f}), "
        f"blind_B FPR={s['benign_blind_B_fpr_pct']:.2f}% "
        f"(95% UCB={s['benign_blind_B_clopper_pearson_95_ucb']:.6f})"
    )
    print(
        f"Baseline Lift (dev_B)  : H3 Stage1Rec +{s['dev_B_h3_lift_vs_hearthprobe_stage1_recovery_pp']:.2f} pp | "
        f"H3 E2E +{s['dev_B_h3_lift_vs_hearthprobe_e2e_pp']:.2f} pp | "
        f"H4 E2E +{s['dev_B_h4_lift_vs_hearthprobe_e2e_pp']:.2f} pp | "
        f"Combined +{s['dev_B_combined_lift_vs_hearthprobe_e2e_pp']:.2f} pp"
    )
    print(
        f"Baseline Lift (blind_B): H3 Stage1Rec +{s['blind_B_h3_lift_vs_hearthprobe_stage1_recovery_pp']:.2f} pp | "
        f"H3 E2E +{s['blind_B_h3_lift_vs_hearthprobe_e2e_pp']:.2f} pp | "
        f"H4 E2E +{s['blind_B_h4_lift_vs_hearthprobe_e2e_pp']:.2f} pp | "
        f"Combined +{s['blind_B_combined_lift_vs_hearthprobe_e2e_pp']:.2f} pp"
    )
    lat_r = s["latency_dev_blind_realistic_non_bomb"]
    lat_a = s["latency_dev_blind_all"]
    print(
        f"Latency (dev_B+blind_B): realistic p50={lat_r['p50_ms']}ms p95={lat_r['p95_ms']}ms p99={lat_r['p99_ms']}ms | "
        f"all(incl.bombs) p50={lat_a['p50_ms']}ms p95={lat_a['p95_ms']}ms p99={lat_a['p99_ms']}ms max={lat_a['max_ms']}ms"
    )
    print(
        f"3-Run Determinism      : byte_exact={determinism['byte_exact']} "
        f"({determinism['total_invocations']} runs, digest={determinism['run_sha256_digests'][0][:16]}...)"
    )
    print(f"Scorecard saved to     : {args.output}")
    print("=" * 84)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
