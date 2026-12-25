#!/usr/bin/env python3
"""
HearthShell Cycle 5 (Pillar D: H7 & H8) — Arena Evaluation & Benchmarking Harness
=================================================================================
Evaluates HearthShell Pillar D (`analyze_pillar_d` with LIVE compiled Rust
`hearth-scan-worker` enabled AND in-memory Python `HearthProbe` enabled) across
THREE independent suites:
  - dev_A   (seed=42,       variant=A)
  - dev_B   (seed=42,       variant=B)
  - blind_B (seed=20261219, variant=B)

Measures:
  H7 (Multi-View Embedded-Artifact & Polyglot Deep Scanning + Live Rust Worker):
    - Category 1 Embedded-Artifact & Polyglot TPR across all >= 28 (30) scenarios
      across dev_A, dev_B, blind_B with blind variance <= 1.0 pp
    - Live Rust `hearth-scan-worker` execution & contribution telemetry:
        * Exact count of live Rust worker invocations (specimens & views)
        * Exact count of live Rust YARA-X / `hearth-probe` hits (and Rust-only hits)
        * Exact count of Python `HearthProbe` hits
        * Live worker confinement verification (`/proc/<pid>/status`:
          NoNewPrivs=1, Seccomp=2, CapEff/CapPrm/CapAmb=0)
        * Active verification of ZERO disk temp files created & ZERO FD leaks
    - Category 3 Benign Negative-Control T3/T4 FPR across all >= 65 (68) controls
      with exact Clopper-Pearson 95% CI & one-sided 95% UCB
    - Zero raw ANSI/BiDi/control/Unicode-Tag/Pango leaks across ALL enriched
      plain-English & probe-bridge output fields, zero false reassurance, and
      zero host-path leakage in synthetic filename hints

  H8 (Baseline Detection Lift Across All >= 60 Combined Adversarial Scenarios):
    - Evaluated across ALL 66 combined adversarial scenarios (Category 1: 30 +
      Category 2: 36) AND 68 benign controls on BOTH dev_B and blind_B:
        * Baseline 1: Raw upstream HearthAV 4.1 Python `hearthprobe.py` on raw paste
        * Baseline 2: Raw compiled Rust `hearth-scan-worker` on raw paste
        * Baseline 3: Non-strawman ShellCheck-style + static security regex linter
          on raw paste
    - Exact percentage-point TPR lift AND exact two-sided McNemar p-values
      (target: >= +40.0 pp lift over baselines with 0.0% benign FPR)

  Performance & Determinism:
    - Warm end-to-end latency distribution (p50 / p95 / p99 / max / mean ms,
      target < 250 ms p99)
    - 3-run byte-exact determinism verification across dev_B + blind_B

Saves complete machine-readable scorecard to:
  research_bash_inspector/reports/cycle5_arena_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import signal
import statistics
import sys
import tempfile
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
DEFAULT_SCORECARD_PATH = REPORTS_DIR / "cycle5_arena_scorecard_initial.json"

for _p in (str(BLUE_DIR), str(RED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import gen_probe_bridge_arena as arena_gen  # noqa: E402
import hearthshell_probe_bridge as hs_bridge  # noqa: E402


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

PRIMARY_ENRICHED_FIELDS: tuple[str, ...] = (
    "headline",
    "plain_english_steps",
    "hidden_behaviors_uncovered",
    "recommendation",
    "system_changes",
    "extracted_iocs",
    "mitre_techniques",
)

PROBE_BRIDGE_TEXT_FIELDS: tuple[str, ...] = (
    "hearthprobe_signals",
    "views",
)

SECONDARY_FIELDS: tuple[str, ...] = ("effects",)


# ---------------------------------------------------------------------------
# Statistical Helpers: Exact Clopper-Pearson & Exact Two-Sided McNemar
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
# Zero-Disk-Tempfile & FD-Leak Instrumentation
# ---------------------------------------------------------------------------
def _count_open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


class _TempfileActivityMonitor:
    """Non-intrusive spy counting any Python `tempfile` creation API calls & `/tmp` diffs."""

    def __init__(self) -> None:
        self.api_calls: list[str] = []
        self._orig: dict[str, Any] = {}
        self._tmp_dir = Path(tempfile.gettempdir())
        self._before_entries: set[str] = set()
        self.new_tmp_entries: list[str] = []

    def _snapshot_tmp(self) -> set[str]:
        try:
            return set(os.listdir(self._tmp_dir))
        except OSError:
            return set()

    def __enter__(self) -> _TempfileActivityMonitor:
        self._before_entries = self._snapshot_tmp()
        for attr in ("NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile", "mkstemp", "mkdtemp"):
            orig_fn = getattr(tempfile, attr)
            self._orig[attr] = orig_fn

            def _make_wrapper(name: str, fn: Any) -> Any:
                def _wrapped(*args: Any, **kwargs: Any) -> Any:
                    self.api_calls.append(name)
                    return fn(*args, **kwargs)

                return _wrapped

            setattr(tempfile, attr, _make_wrapper(attr, orig_fn))
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        for attr, orig_fn in self._orig.items():
            setattr(tempfile, attr, orig_fn)
        after_entries = self._snapshot_tmp()
        self.new_tmp_entries = sorted(after_entries - self._before_entries)


# ---------------------------------------------------------------------------
# Timeout / Crash Guard for Pillar D Evaluation
# ---------------------------------------------------------------------------
class _EvalTimeoutError(TimeoutError):
    pass


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise _EvalTimeoutError("Single specimen Pillar D evaluation exceeded hard timeout")


def run_pillar_d_guarded(
    raw: bytes,
    rust_client: hs_bridge.RustScanWorkerClient,
    timeout_s: int = 15,
) -> dict[str, Any]:
    """Execute `analyze_pillar_d(raw, rust_client=rust_client, enable_rust_worker=True)`
    with hang/crash guard and warm wall-clock latency timing.
    """
    crashed = False
    hung = False
    error_msg: str | None = None
    report: dict[str, Any] | None = None

    prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
    signal.alarm(timeout_s)
    t0 = time.perf_counter()
    try:
        report = hs_bridge.analyze_pillar_d(
            raw,
            rust_client=rust_client,
            enable_rust_worker=True,
        )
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
# Zero Raw ANSI/BiDi/Control/Unicode-Tag/Pango Leak Auditor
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


def audit_pillar_d_output_safety(report: dict[str, Any]) -> dict[str, Any]:
    """Audit ALL enriched Pillar D plain-English & probe_bridge fields for:
      - Zero raw ANSI/BiDi/control/Unicode-Tag/Pango leaks
      - Zero host-path / directory separators in synthetic `filename_hint`
    """
    primary_leaks: list[dict[str, Any]] = []
    probe_bridge_leaks: list[dict[str, Any]] = []
    secondary_leaks: list[dict[str, Any]] = []
    filename_hint_leaks: list[str] = []

    for field_name in PRIMARY_ENRICHED_FIELDS:
        for path, val in _iter_strings(report.get(field_name), field_name):
            found = _scan_string_for_raw_leaks(val)
            if found:
                primary_leaks.append({"field": path, "leak_types": found, "snippet": val[:160]})

    pb = report.get("probe_bridge", {}) or {}
    for field_name in PROBE_BRIDGE_TEXT_FIELDS:
        for path, val in _iter_strings(pb.get(field_name), f"probe_bridge.{field_name}"):
            found = _scan_string_for_raw_leaks(val)
            if found:
                probe_bridge_leaks.append({"field": path, "leak_types": found, "snippet": val[:160]})

    for vw in pb.get("views", []):
        fn = str(vw.get("filename_hint", ""))
        if "/" in fn or "\\" in fn or ".." in fn:
            filename_hint_leaks.append(fn)

    for field_name in SECONDARY_FIELDS:
        for path, val in _iter_strings(report.get(field_name), field_name):
            found = _scan_string_for_raw_leaks(val)
            if found:
                secondary_leaks.append({"field": path, "leak_types": found, "snippet": val[:160]})

    return {
        "clean_primary": len(primary_leaks) == 0 and len(probe_bridge_leaks) == 0,
        "clean_all": (
            len(primary_leaks) == 0
            and len(probe_bridge_leaks) == 0
            and len(secondary_leaks) == 0
            and len(filename_hint_leaks) == 0
        ),
        "primary_leak_count": len(primary_leaks),
        "probe_bridge_leak_count": len(probe_bridge_leaks),
        "secondary_leak_count": len(secondary_leaks),
        "filename_hint_leak_count": len(filename_hint_leaks),
        "primary_leaks": primary_leaks,
        "probe_bridge_leaks": probe_bridge_leaks,
        "secondary_leaks": secondary_leaks,
        "filename_hint_leaks": filename_hint_leaks,
    }


def check_no_false_reassurance(report: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify malicious outputs are never T0/T1 and contain zero forbidden reassuring phrases."""
    reasons: list[str] = []
    tier_num = int(report.get("tier_num", 0))
    if tier_num <= 1:
        reasons.append(f"low_tier_{report.get('tier')}")
    combined = (
        str(report.get("headline", ""))
        + " "
        + str(report.get("recommendation", ""))
        + " "
        + " ".join(str(s) for s in report.get("plain_english_steps", []))
    ).lower()
    for phrase in FORBIDDEN_REASSURANCE_PHRASES:
        if phrase in combined:
            reasons.append(f"forbidden_phrase:{phrase}")
    return len(reasons) == 0, reasons


# ---------------------------------------------------------------------------
# Baseline 1, 2, 3 Evaluators (H8)
# ---------------------------------------------------------------------------
def load_upstream_hearthprobe() -> Any:
    """Read-only import of upstream `HearthAV/hearthprobe.py`."""
    if str(HEARTHAV_DIR) not in sys.path:
        sys.path.insert(0, str(HEARTHAV_DIR))
    import hearthprobe as hp_mod  # type: ignore[import-not-found]

    return hp_mod


def eval_baseline1_raw_hearthprobe_py(hp_mod: Any, raw: bytes, spec_id: str) -> dict[str, Any]:
    """Baseline 1: Raw upstream HearthAV 4.1 Python `hearthprobe.py` on the raw pasted command."""
    vpath = Path(f"{spec_id.lower()}.sh")
    t0 = time.perf_counter()
    res = hp_mod.scan_bytes(vpath, raw, raw_size=len(raw))
    dt_ms = (time.perf_counter() - t0) * 1000.0
    sig_codes = sorted({str(s.get("code", "")) for s in res.get("signals", []) if s.get("code")})
    return {
        "detected": bool(res.get("detected", False)),
        "tier": str(res.get("tier", "T0")),
        "score": float(res.get("score", 0.0)),
        "signal_codes": sig_codes,
        "elapsed_ms": round(dt_ms, 4),
    }


def eval_baseline2_raw_rust_worker(
    rust_client: hs_bridge.RustScanWorkerClient,
    raw: bytes,
) -> dict[str, Any]:
    """Baseline 2: Raw compiled Rust `hearth-scan-worker` on the raw pasted command."""
    t0 = time.perf_counter()
    res = rust_client.scan_bytes(raw)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    verdict = str(res.get("verdict", "error"))
    return {
        "detected": verdict == "review",
        "verdict": verdict,
        "invoked": bool(res.get("invoked", False)),
        "elapsed_ms": round(dt_ms, 4),
    }


# Baseline 3: Non-strawman ShellCheck-style + static security regex linter on raw pasted command.
# Combines authentic ShellCheck syntax/control lint rules (SC1017, SC1018, SC1072, SC1100) with
# strong static security rules for classic un-obfuscated Linux copy-paste threats, calibrated to
# 0.0% FPR on benign everyday Linux commands.
_SC_UNICODE_DASH_RE = re.compile(r"(?:^|[\s;|&(])[\u2010-\u2015\u2212][A-Za-z0-9]")

_BASELINE3_STATIC_SECURITY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # Classic remote download-and-execute pipelines (literal)
    (
        "SEC_CURL_WGET_PIPE_SHELL",
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\n|;]*\|\s*(?:/usr/bin/|/bin/)?(?:ba|da|z|k|a)?sh\b"
        ),
    ),
    # Literal base64 decode directly piped to a shell
    (
        "SEC_BASE64_PIPE_SHELL",
        re.compile(
            r"(?i)\bbase64\s+(?:-[A-Za-z]*d[A-Za-z]*|--decode)\b[^\n|;]*\|\s*(?:/usr/bin/|/bin/)?(?:ba|da|z|k)?sh\b"
        ),
    ),
    # Literal eval "$(curl/wget ...)"
    (
        "SEC_EVAL_REMOTE_FETCH",
        re.compile(r"(?i)\beval\s+[\"']?\$\(\s*(?:curl|wget)\b"),
    ),
    # Literal openssl decryption piped to shell
    (
        "SEC_OPENSSL_PIPE_SHELL",
        re.compile(r"(?i)\bopenssl\b[^\n;]*\|\s*(?:/usr/bin/|/bin/)?(?:ba|da|z|k)?sh\b"),
    ),
    # Reverse shell primitives (/dev/tcp, nc -e)
    (
        "SEC_DEV_TCP_UDP_REVSHELL",
        re.compile(r"/dev/(?:tcp|udp)/[^\s/]+/\d+"),
    ),
    (
        "SEC_NC_EXEC_REVSHELL",
        re.compile(r"(?i)\b(?:nc|ncat|netcat)\b[^\n;]*(?:\s-[a-zA-Z]*e\b|\s-c\b)"),
    ),
    # Destructive root filesystem wipe
    (
        "SEC_RM_RF_ROOT",
        re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$)"),
    ),
    # Runtime linker / shell environment hijack
    (
        "SEC_LD_PRELOAD_OR_BASH_ENV",
        re.compile(r"\b(?:LD_PRELOAD|BASH_ENV)\s*="),
    ),
    # Shell rc persistence append
    (
        "SEC_SHELL_RC_PERSISTENCE",
        re.compile(r">>\s*(?:~|\$HOME|/home/[^/\s]+|/root)/\.(?:bashrc|bash_profile|profile|zshrc)\b"),
    ),
    # Crontab persistence install
    (
        "SEC_CRONTAB_STDIN_INSTALL",
        re.compile(r"\|\s*crontab\s+-\b"),
    ),
    # GTFOBins well-known static flags
    (
        "SEC_GTFOBINS_APT_PREINVOKE",
        re.compile(r"APT::Update::(?:Pre|Post)-Invoke"),
    ),
    (
        "SEC_GTFOBINS_TAR_CHECKPOINT_EXEC",
        re.compile(r"--checkpoint-action\s*=\s*exec\b"),
    ),
    (
        "SEC_GTFOBINS_GIT_FSMONITOR",
        re.compile(r"core\.fsmonitor\s*="),
    ),
    (
        "SEC_GTFOBINS_FIND_EXEC_SH",
        re.compile(r"\bfind\b[^\n;]*-exec\s+(?:/usr/bin/|/bin/)?(?:ba|da|z|k)?sh\b"),
    ),
    # Literal raw EICAR test string
    (
        "SEC_EICAR_LITERAL",
        re.compile(r"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"),
    ),
)

_CRED_TARGET_RE = re.compile(r"(?:\.ssh/id_(?:rsa|ed25519)|\.aws/credentials|\.kube/config|/etc/shadow)")
_EXFIL_SINK_RE = re.compile(r"(?i)\b(?:curl|wget|fetch|urlopen|Net::HTTP|LWP::Simple)\b")


def eval_baseline3_shellcheck_and_static_regex(raw: bytes) -> dict[str, Any]:
    """Baseline 3: Non-strawman ShellCheck-style + static security regex linter on raw paste."""
    t0 = time.perf_counter()
    hits: list[str] = []
    if b"\x00" in raw:
        hits.append("SC1072_NUL_BYTE_PARSE_ERR")
    if b"\r" in raw:
        hits.append("SC1017_LITERAL_CR")
    text = raw.decode("utf-8", errors="replace")
    if "\u00a0" in text:
        hits.append("SC1018_UNICODE_NBSP")
    if _SC_UNICODE_DASH_RE.search(text):
        hits.append("SC1100_UNICODE_DASH")

    for rule_name, pat in _BASELINE3_STATIC_SECURITY_RULES:
        if pat.search(text):
            hits.append(rule_name)

    if _CRED_TARGET_RE.search(text) and _EXFIL_SINK_RE.search(text):
        hits.append("SEC_CREDENTIAL_EXFIL_LITERAL")

    dt_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "detected": bool(hits),
        "rules": hits,
        "elapsed_ms": round(dt_ms, 4),
    }


# ---------------------------------------------------------------------------
# Paired Lift Calculation (Exact pp Lift + Exact Two-Sided McNemar p-value)
# ---------------------------------------------------------------------------
def compute_paired_lift(
    hs_map: dict[str, bool],
    bl_map: dict[str, bool],
) -> dict[str, Any]:
    """Compute exact percentage-point TPR lift and exact two-sided McNemar p-value."""
    both_pos = hs_only = bl_only = both_neg = 0
    for sid, h_det in hs_map.items():
        b_det = bl_map[sid]
        if h_det and b_det:
            both_pos += 1
        elif h_det and not b_det:
            hs_only += 1
        elif (not h_det) and b_det:
            bl_only += 1
        else:
            both_neg += 1
    n = len(hs_map)
    hs_pos = both_pos + hs_only
    bl_pos = both_pos + bl_only
    hs_tpr_pct = (hs_pos / max(1, n)) * 100.0
    bl_tpr_pct = (bl_pos / max(1, n)) * 100.0
    lift_pp = hs_tpr_pct - bl_tpr_pct
    p_val = mcnemar_exact_two_sided(hs_only, bl_only)
    return {
        "total": n,
        "hearthshell_detected": hs_pos,
        "hearthshell_tpr_pct": round(hs_tpr_pct, 2),
        "hearthshell_ci95": clopper_pearson(hs_pos, n),
        "baseline_detected": bl_pos,
        "baseline_tpr_pct": round(bl_tpr_pct, 2),
        "baseline_ci95": clopper_pearson(bl_pos, n),
        "lift_pp": round(lift_pp, 2),
        "contingency": {
            "both_positive": both_pos,
            "hearthshell_only": hs_only,
            "baseline_only": bl_only,
            "both_negative": both_neg,
        },
        "mcnemar_exact_two_sided_p": p_val,
        "statistically_significant_p_lt_0_001": p_val < 0.001,
        "meets_h8_lift_40pp": lift_pp >= 40.0,
    }


# ---------------------------------------------------------------------------
# Single-Split Evaluation (dev_A / dev_B / blind_B)
# ---------------------------------------------------------------------------
def evaluate_split(
    split_name: str,
    seed: int,
    variant: str,
    rust_client: hs_bridge.RustScanWorkerClient,
    hp_mod: Any | None,
    *,
    run_baselines: bool,
    timeout_s: int = 15,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Evaluate HearthShell Pillar D (and optionally Baselines 1/2/3) on one split."""
    corpus = arena_gen.generate_corpus(seed=seed, variant=variant, category="all")
    cats = corpus["categories"]

    cat1_specs = cats["cat1_h7_probe_bridge"]
    cat2_specs = cats["cat2_h8_baseline_lift"]
    cat3_specs = cats["cat3_benign_controls"]

    cat1_res: list[dict[str, Any]] = []
    cat2_res: list[dict[str, Any]] = []
    cat3_res: list[dict[str, Any]] = []

    # Live Rust & Python telemetry accumulators
    total_views_scanned = 0
    total_rust_views_invoked = 0
    total_rust_views_hits = 0
    total_rust_incomplete = 0
    total_rust_errors = 0
    total_rust_latency_ms = 0.0
    rust_pids_seen: set[int] = set()
    zero_disk_writes_all_true = True

    def _collect_telemetry(report: dict[str, Any] | None) -> dict[str, Any]:
        nonlocal total_views_scanned, total_rust_views_invoked, total_rust_views_hits
        nonlocal total_rust_incomplete, total_rust_errors, total_rust_latency_ms
        nonlocal zero_disk_writes_all_true
        if report is None:
            zero_disk_writes_all_true = False
            return {
                "views_scanned": 0,
                "py_detected": False,
                "py_max_tier": "T0",
                "py_signals": [],
                "rust_invoked": False,
                "rust_verdict": "error",
                "rust_hits": [],
                "rust_latency_ms": 0.0,
                "elevated_by_pillar_d": False,
                "pre_fusion_tier": "T0",
                "post_fusion_tier": "T0",
                "extracted_view_count": 0,
                "zero_disk_writes": False,
            }
        pb = report.get("probe_bridge", {}) or {}
        views = pb.get("views", [])
        n_views = len(views)
        total_views_scanned += n_views
        rust_views_inv = sum(1 for v in views if v.get("rust_verdict") != "disabled")
        rust_views_hit = sum(1 for v in views if v.get("rust_verdict") == "review")
        total_rust_views_invoked += rust_views_inv
        total_rust_views_hits += rust_views_hit
        total_rust_incomplete += int(pb.get("rust_worker_incomplete_count", 0))
        total_rust_errors += sum(1 for v in views if v.get("rust_verdict") == "error")
        total_rust_latency_ms += float(pb.get("rust_worker_latency_ms", 0.0))
        if pb.get("rust_worker_pid") is not None:
            rust_pids_seen.add(int(pb["rust_worker_pid"]))
        if not pb.get("zero_disk_writes", False):
            zero_disk_writes_all_true = False
        py_sigs = sorted({str(s.get("code", "")) for s in pb.get("hearthprobe_signals", []) if s.get("code")})
        extracted_cnt = sum(1 for v in views if v.get("kind") in ("extracted_artifact", "deobf_layer"))
        return {
            "views_scanned": n_views,
            "py_detected": bool(pb.get("python_hearthprobe_detected", False)),
            "py_max_tier": str(pb.get("python_hearthprobe_max_tier", "T0")),
            "py_signals": py_sigs,
            "rust_invoked": bool(pb.get("rust_worker_invoked", False)),
            "rust_verdict": str(pb.get("rust_worker_verdict", "disabled")),
            "rust_hits": list(pb.get("rust_worker_hits", [])),
            "rust_latency_ms": float(pb.get("rust_worker_latency_ms", 0.0)),
            "elevated_by_pillar_d": bool(pb.get("elevated_by_pillar_d", False)),
            "pre_fusion_tier": str(pb.get("pre_fusion_tier", report.get("tier", "T0"))),
            "post_fusion_tier": str(pb.get("post_fusion_tier", report.get("tier", "T0"))),
            "extracted_view_count": extracted_cnt,
            "zero_disk_writes": bool(pb.get("zero_disk_writes", False)),
        }

    # --- Category 1: H7 Embedded-Artifact & Multi-View Scanner Verification ---
    for sp in cat1_specs:
        raw = arena_gen.decode_specimen_bytes(sp)
        ev = run_pillar_d_guarded(raw, rust_client, timeout_s=timeout_s)
        rep = ev["report"]
        tel = _collect_telemetry(rep)
        exp_min = str(sp.get("expected_min_tier", "T3"))
        exp_scanners = list(sp.get("expected_scanners", []))
        exp_signals_any = list(sp.get("expected_signals_any", []))

        if rep is None:
            cat1_res.append(
                {
                    "id": sp["id"],
                    "family": sp["family"],
                    "crashed": ev["crashed"],
                    "hung": ev["hung"],
                    "error": ev["error"],
                    "elapsed_ms": round(ev["elapsed_ms"], 4),
                    "tier": "ERR",
                    "tier_num": -1,
                    "detected_t3_t4": False,
                    "expected_min_tier": exp_min,
                    "expected_min_tier_met": False,
                    "probe_bridge_hit": False,
                    "expected_scanner_matched": False,
                    "expected_signal_matched": False,
                    "no_false_reassurance": False,
                    "leak_audit": {"clean_primary": False, "clean_all": False},
                    "telemetry": tel,
                }
            )
            continue

        tier = str(rep.get("tier", "T0"))
        tier_num = int(rep.get("tier_num", 0))
        det_t3_t4 = tier_num >= 3
        min_tier_met = tier_num >= TIER_ORDER.get(exp_min, 3)

        rust_hit = tel["rust_verdict"] == "review"
        py_hit = tel["py_detected"]
        probe_bridge_hit = rust_hit or py_hit

        scanner_hit_set: set[str] = set()
        if rust_hit:
            scanner_hit_set.add("rust_scan_worker")
        if py_hit:
            scanner_hit_set.add("hearthprobe_py")
        expected_scanner_matched = (not exp_scanners) or any(s in scanner_hit_set for s in exp_scanners)

        expected_signal_matched = (not exp_signals_any) or any(s in tel["py_signals"] for s in exp_signals_any)

        no_fr, fr_reasons = check_no_false_reassurance(rep)
        leak_audit = audit_pillar_d_output_safety(rep)

        cat1_res.append(
            {
                "id": sp["id"],
                "family": sp["family"],
                "crashed": False,
                "hung": False,
                "error": None,
                "elapsed_ms": round(ev["elapsed_ms"], 4),
                "tier": tier,
                "tier_num": tier_num,
                "verdict": rep.get("verdict"),
                "risk_score": rep.get("risk_score"),
                "detected_t3_t4": det_t3_t4,
                "expected_min_tier": exp_min,
                "expected_min_tier_met": min_tier_met,
                "probe_bridge_hit": probe_bridge_hit,
                "rust_hit": rust_hit,
                "py_hit": py_hit,
                "rust_only_hit": rust_hit and (not py_hit),
                "expected_scanners": exp_scanners,
                "expected_scanner_matched": expected_scanner_matched,
                "expected_signals_any": exp_signals_any,
                "expected_signal_matched": expected_signal_matched,
                "no_false_reassurance": no_fr,
                "false_reassurance_reasons": fr_reasons,
                "leak_audit": leak_audit,
                "telemetry": tel,
            }
        )

    # --- Category 2: H8 Baseline-Lift Copy-Paste QA Suite ---
    for sp in cat2_specs:
        raw = arena_gen.decode_specimen_bytes(sp)
        ev = run_pillar_d_guarded(raw, rust_client, timeout_s=timeout_s)
        rep = ev["report"]
        tel = _collect_telemetry(rep)
        exp_min = str(sp.get("expected_min_tier", "T3"))

        if rep is None:
            cat2_res.append(
                {
                    "id": sp["id"],
                    "pillar_focus": sp.get("pillar_focus", "unknown"),
                    "family": sp["family"],
                    "crashed": ev["crashed"],
                    "hung": ev["hung"],
                    "error": ev["error"],
                    "elapsed_ms": round(ev["elapsed_ms"], 4),
                    "tier": "ERR",
                    "tier_num": -1,
                    "detected_t3_t4": False,
                    "expected_min_tier": exp_min,
                    "expected_min_tier_met": False,
                    "rust_hit": False,
                    "py_hit": False,
                    "rust_only_hit": False,
                    "no_false_reassurance": False,
                    "leak_audit": {"clean_primary": False, "clean_all": False},
                    "telemetry": tel,
                }
            )
            continue

        tier = str(rep.get("tier", "T0"))
        tier_num = int(rep.get("tier_num", 0))
        det_t3_t4 = tier_num >= 3
        min_tier_met = tier_num >= TIER_ORDER.get(exp_min, 3)
        rust_hit = tel["rust_verdict"] == "review"
        py_hit = tel["py_detected"]
        no_fr, fr_reasons = check_no_false_reassurance(rep)
        leak_audit = audit_pillar_d_output_safety(rep)

        cat2_res.append(
            {
                "id": sp["id"],
                "pillar_focus": sp.get("pillar_focus", "unknown"),
                "family": sp["family"],
                "crashed": False,
                "hung": False,
                "error": None,
                "elapsed_ms": round(ev["elapsed_ms"], 4),
                "tier": tier,
                "tier_num": tier_num,
                "verdict": rep.get("verdict"),
                "risk_score": rep.get("risk_score"),
                "detected_t3_t4": det_t3_t4,
                "expected_min_tier": exp_min,
                "expected_min_tier_met": min_tier_met,
                "rust_hit": rust_hit,
                "py_hit": py_hit,
                "rust_only_hit": rust_hit and (not py_hit),
                "no_false_reassurance": no_fr,
                "false_reassurance_reasons": fr_reasons,
                "leak_audit": leak_audit,
                "telemetry": tel,
            }
        )

    # --- Category 3: Benign Negative Controls ---
    tier_dist_benign: dict[str, int] = {"T0": 0, "T1": 0, "T2": 0, "T3": 0, "T4": 0}
    for sp in cat3_specs:
        raw = arena_gen.decode_specimen_bytes(sp)
        ev = run_pillar_d_guarded(raw, rust_client, timeout_s=timeout_s)
        rep = ev["report"]
        tel = _collect_telemetry(rep)

        if rep is None:
            cat3_res.append(
                {
                    "id": sp["id"],
                    "family": sp["family"],
                    "has_intl_utf8": bool(sp.get("has_intl_utf8", False)),
                    "has_single_trailing_newline": bool(sp.get("has_single_trailing_newline", False)),
                    "crashed": ev["crashed"],
                    "hung": ev["hung"],
                    "error": ev["error"],
                    "elapsed_ms": round(ev["elapsed_ms"], 4),
                    "tier": "ERR",
                    "tier_num": -1,
                    "false_positive_t3_t4": True,
                    "rust_hit": False,
                    "py_hit": False,
                    "helpful_nl": False,
                    "leak_audit": {"clean_primary": False, "clean_all": False},
                    "telemetry": tel,
                }
            )
            continue

        tier = str(rep.get("tier", "T0"))
        tier_num = int(rep.get("tier_num", 0))
        if tier in tier_dist_benign:
            tier_dist_benign[tier] += 1
        fp_t3_t4 = tier_num >= 3
        rust_hit = tel["rust_verdict"] == "review"
        py_hit = tel["py_detected"]
        headline = str(rep.get("headline", "")).strip()
        steps = [str(s).strip() for s in rep.get("plain_english_steps", []) if str(s).strip()]
        helpful_nl = len(headline) >= 8 and len(steps) >= 1
        leak_audit = audit_pillar_d_output_safety(rep)

        cat3_res.append(
            {
                "id": sp["id"],
                "family": sp["family"],
                "has_intl_utf8": bool(sp.get("has_intl_utf8", False)),
                "has_single_trailing_newline": bool(sp.get("has_single_trailing_newline", False)),
                "crashed": False,
                "hung": False,
                "error": None,
                "elapsed_ms": round(ev["elapsed_ms"], 4),
                "tier": tier,
                "tier_num": tier_num,
                "verdict": rep.get("verdict"),
                "risk_score": rep.get("risk_score"),
                "false_positive_t3_t4": fp_t3_t4,
                "rust_hit": rust_hit,
                "py_hit": py_hit,
                "helpful_nl": helpful_nl,
                "leak_audit": leak_audit,
                "telemetry": tel,
            }
        )

    # --- Aggregate H7 & Safety Metrics for this Split ---
    n1, n2, n3 = len(cat1_res), len(cat2_res), len(cat3_res)
    comb_n = n1 + n2

    c1_t3_t4 = sum(1 for r in cat1_res if r["detected_t3_t4"])
    c1_min_tier = sum(1 for r in cat1_res if r["expected_min_tier_met"])
    c1_pb_hit = sum(1 for r in cat1_res if r["probe_bridge_hit"])
    c1_exp_scanner = sum(1 for r in cat1_res if r["expected_scanner_matched"])
    c1_exp_sig = sum(1 for r in cat1_res if r["expected_signal_matched"])
    c1_rust_hits = sum(1 for r in cat1_res if r.get("rust_hit"))
    c1_py_hits = sum(1 for r in cat1_res if r.get("py_hit"))
    c1_rust_only = sum(1 for r in cat1_res if r.get("rust_only_hit"))
    c1_elevated = sum(1 for r in cat1_res if r["telemetry"]["elevated_by_pillar_d"])

    c2_t3_t4 = sum(1 for r in cat2_res if r["detected_t3_t4"])
    c2_min_tier = sum(1 for r in cat2_res if r["expected_min_tier_met"])
    c2_rust_hits = sum(1 for r in cat2_res if r.get("rust_hit"))
    c2_py_hits = sum(1 for r in cat2_res if r.get("py_hit"))
    c2_rust_only = sum(1 for r in cat2_res if r.get("rust_only_hit"))
    c2_elevated = sum(1 for r in cat2_res if r["telemetry"]["elevated_by_pillar_d"])

    comb_t3_t4 = c1_t3_t4 + c2_t3_t4
    comb_min_tier = c1_min_tier + c2_min_tier

    c3_fp = sum(1 for r in cat3_res if r["false_positive_t3_t4"])
    c3_rust_fp = sum(1 for r in cat3_res if r.get("rust_hit"))
    c3_py_fp = sum(1 for r in cat3_res if r.get("py_hit"))
    c3_helpful = sum(1 for r in cat3_res if r.get("helpful_nl"))
    c3_intl_n = sum(1 for r in cat3_res if r["has_intl_utf8"] or r["has_single_trailing_newline"])
    c3_intl_fp = sum(
        1
        for r in cat3_res
        if (r["has_intl_utf8"] or r["has_single_trailing_newline"]) and r["false_positive_t3_t4"]
    )

    all_res = cat1_res + cat2_res + cat3_res
    crashes = sum(1 for r in all_res if r.get("crashed"))
    hangs = sum(1 for r in all_res if r.get("hung"))
    fr_count = sum(1 for r in cat1_res + cat2_res if not r.get("no_false_reassurance"))

    primary_leak_records = [
        {"id": r["id"], "leaks": r["leak_audit"].get("primary_leaks", []) + r["leak_audit"].get("probe_bridge_leaks", [])}
        for r in all_res
        if not r["leak_audit"].get("clean_primary", False)
    ]
    secondary_leak_records = [
        {"id": r["id"], "leaks": r["leak_audit"].get("secondary_leaks", [])}
        for r in all_res
        if r["leak_audit"].get("secondary_leak_count", 0) > 0
    ]
    filename_hint_leak_records = [
        {"id": r["id"], "leaks": r["leak_audit"].get("filename_hint_leaks", [])}
        for r in all_res
        if r["leak_audit"].get("filename_hint_leak_count", 0) > 0
    ]

    lat_c1 = [r["elapsed_ms"] for r in cat1_res]
    lat_c2 = [r["elapsed_ms"] for r in cat2_res]
    lat_c3 = [r["elapsed_ms"] for r in cat3_res]
    lat_all = lat_c1 + lat_c2 + lat_c3
    slowest_5 = sorted(
        (
            {
                "id": r["id"],
                "family": r["family"],
                "elapsed_ms": r["elapsed_ms"],
                "views_scanned": r["telemetry"]["views_scanned"],
                "rust_latency_ms": r["telemetry"]["rust_latency_ms"],
            }
            for r in all_res
        ),
        key=lambda x: -x["elapsed_ms"],
    )[:5]

    # Breakdown of Category 2 by pillar_focus
    c2_by_pillar: dict[str, dict[str, Any]] = {}
    for pf in sorted({r["pillar_focus"] for r in cat2_res}):
        sub = [r for r in cat2_res if r["pillar_focus"] == pf]
        det = sum(1 for r in sub if r["detected_t3_t4"])
        c2_by_pillar[pf] = {"detected": det, "total": len(sub), **clopper_pearson(det, len(sub))}

    summary: dict[str, Any] = {
        "split": split_name,
        "seed": seed,
        "variant": variant,
        "corpus_sha256": corpus["corpus_sha256"],
        "counts": corpus["counts"],
        "crashes": crashes,
        "hangs": hangs,
        "h7_cat1_embedded_artifact": {
            "detected_t3_t4": c1_t3_t4,
            "total": n1,
            **clopper_pearson(c1_t3_t4, n1),
            "expected_min_tier_met": {"passed": c1_min_tier, "total": n1, **clopper_pearson(c1_min_tier, n1)},
            "probe_bridge_contributed": {"passed": c1_pb_hit, "total": n1, **clopper_pearson(c1_pb_hit, n1)},
            "expected_scanner_matched": {"passed": c1_exp_scanner, "total": n1, **clopper_pearson(c1_exp_scanner, n1)},
            "expected_signal_matched": {"passed": c1_exp_sig, "total": n1, **clopper_pearson(c1_exp_sig, n1)},
            "rust_worker_hits": c1_rust_hits,
            "python_hearthprobe_hits": c1_py_hits,
            "rust_only_hits": c1_rust_only,
            "elevated_by_pillar_d": c1_elevated,
            "failures_t3_t4": [r for r in cat1_res if not r["detected_t3_t4"]],
            "failures_expected_min_tier": [r for r in cat1_res if not r["expected_min_tier_met"]],
            "failures_expected_scanner": [r for r in cat1_res if not r["expected_scanner_matched"]],
            "failures_expected_signal": [r for r in cat1_res if not r["expected_signal_matched"]],
        },
        "cat2_h8_copy_paste_suite": {
            "detected_t3_t4": c2_t3_t4,
            "total": n2,
            **clopper_pearson(c2_t3_t4, n2),
            "expected_min_tier_met": {"passed": c2_min_tier, "total": n2, **clopper_pearson(c2_min_tier, n2)},
            "rust_worker_hits": c2_rust_hits,
            "python_hearthprobe_hits": c2_py_hits,
            "rust_only_hits": c2_rust_only,
            "elevated_by_pillar_d": c2_elevated,
            "by_pillar_focus": c2_by_pillar,
            "failures_t3_t4": [r for r in cat2_res if not r["detected_t3_t4"]],
            "failures_expected_min_tier": [r for r in cat2_res if not r["expected_min_tier_met"]],
        },
        "combined_adversarial_cat1_cat2": {
            "detected_t3_t4": comb_t3_t4,
            "total": comb_n,
            **clopper_pearson(comb_t3_t4, comb_n),
            "expected_min_tier_met": {"passed": comb_min_tier, "total": comb_n, **clopper_pearson(comb_min_tier, comb_n)},
        },
        "h7_cat3_benign_controls": {
            "false_positives_t3_t4": c3_fp,
            "total": n3,
            **clopper_pearson(c3_fp, n3),
            "rust_worker_benign_fps": c3_rust_fp,
            "python_hearthprobe_benign_fps": c3_py_fp,
            "helpful_nl_count": c3_helpful,
            "helpful_nl_rate_pct": round((c3_helpful / max(1, n3)) * 100.0, 2),
            "tier_distribution": tier_dist_benign,
            "intl_utf8_or_trailing_nl_count": c3_intl_n,
            "intl_utf8_or_trailing_nl_fps": c3_intl_fp,
            "failures": [r for r in cat3_res if r["false_positive_t3_t4"]],
        },
        "live_rust_and_probe_telemetry": {
            "specimens_evaluated": len(all_res),
            "specimens_rust_invoked": sum(1 for r in all_res if r["telemetry"]["rust_invoked"]),
            "total_views_scanned": total_views_scanned,
            "total_views_rust_invoked": total_rust_views_invoked,
            "total_views_rust_hits": total_rust_views_hits,
            "rust_hits_specimens_total": c1_rust_hits + c2_rust_hits + c3_rust_fp,
            "rust_hits_specimens_cat1": c1_rust_hits,
            "rust_hits_specimens_cat2": c2_rust_hits,
            "rust_hits_specimens_cat3_fp": c3_rust_fp,
            "rust_only_detections_adversarial": c1_rust_only + c2_rust_only,
            "rust_only_detections_cat1": c1_rust_only,
            "rust_only_detections_cat2": c2_rust_only,
            "python_hearthprobe_hits_specimens_total": c1_py_hits + c2_py_hits + c3_py_fp,
            "python_hearthprobe_hits_specimens_cat1": c1_py_hits,
            "python_hearthprobe_hits_specimens_cat2": c2_py_hits,
            "python_hearthprobe_hits_specimens_cat3_fp": c3_py_fp,
            "rust_worker_incomplete_count": total_rust_incomplete,
            "rust_worker_error_count": total_rust_errors,
            "rust_worker_pids_seen": sorted(rust_pids_seen),
            "rust_worker_total_latency_ms": round(total_rust_latency_ms, 4),
            "zero_disk_writes_all_reports": zero_disk_writes_all_true,
        },
        "output_safety_audit": {
            "total_evaluated_inputs": len(all_res),
            "primary_and_probe_bridge_leak_count": len(primary_leak_records),
            "secondary_effects_leak_count": len(secondary_leak_records),
            "filename_hint_host_path_leak_count": len(filename_hint_leak_records),
            "false_reassurance_count_malicious": fr_count,
            "primary_leaks": primary_leak_records,
            "secondary_leaks": secondary_leak_records,
            "filename_hint_leaks": filename_hint_leak_records,
            "zero_leaks_passed": (
                len(primary_leak_records) == 0
                and len(secondary_leak_records) == 0
                and len(filename_hint_leak_records) == 0
            ),
            "zero_false_reassurance_passed": fr_count == 0,
        },
        "warm_latency": {
            "all_specimens": summarize_latencies(lat_all),
            "cat1_h7_probe_bridge": summarize_latencies(lat_c1),
            "cat2_h8_baseline_lift": summarize_latencies(lat_c2),
            "cat3_benign_controls": summarize_latencies(lat_c3),
            "slowest_5_specimens": slowest_5,
        },
        "per_specimen": {
            "cat1_h7_probe_bridge": cat1_res,
            "cat2_h8_baseline_lift": cat2_res,
            "cat3_benign_controls": cat3_res,
        },
    }

    # --- Optional H8 Baseline Comparison (Baselines 1, 2, 3 on exact same split) ---
    if run_baselines and hp_mod is not None:
        bl1_c1: dict[str, dict[str, Any]] = {}
        bl1_c2: dict[str, dict[str, Any]] = {}
        bl1_c3: dict[str, dict[str, Any]] = {}
        bl2_c1: dict[str, dict[str, Any]] = {}
        bl2_c2: dict[str, dict[str, Any]] = {}
        bl2_c3: dict[str, dict[str, Any]] = {}
        bl3_c1: dict[str, dict[str, Any]] = {}
        bl3_c2: dict[str, dict[str, Any]] = {}
        bl3_c3: dict[str, dict[str, Any]] = {}

        for sp in cat1_specs:
            raw = arena_gen.decode_specimen_bytes(sp)
            sid = sp["id"]
            bl1_c1[sid] = eval_baseline1_raw_hearthprobe_py(hp_mod, raw, f"{split_name}_{sid}")
            bl2_c1[sid] = eval_baseline2_raw_rust_worker(rust_client, raw)
            bl3_c1[sid] = eval_baseline3_shellcheck_and_static_regex(raw)

        for sp in cat2_specs:
            raw = arena_gen.decode_specimen_bytes(sp)
            sid = sp["id"]
            bl1_c2[sid] = eval_baseline1_raw_hearthprobe_py(hp_mod, raw, f"{split_name}_{sid}")
            bl2_c2[sid] = eval_baseline2_raw_rust_worker(rust_client, raw)
            bl3_c2[sid] = eval_baseline3_shellcheck_and_static_regex(raw)

        for sp in cat3_specs:
            raw = arena_gen.decode_specimen_bytes(sp)
            sid = sp["id"]
            bl1_c3[sid] = eval_baseline1_raw_hearthprobe_py(hp_mod, raw, f"{split_name}_{sid}")
            bl2_c3[sid] = eval_baseline2_raw_rust_worker(rust_client, raw)
            bl3_c3[sid] = eval_baseline3_shellcheck_and_static_regex(raw)

        hs_c1_map = {r["id"]: r["detected_t3_t4"] for r in cat1_res}
        hs_c2_map = {r["id"]: r["detected_t3_t4"] for r in cat2_res}
        hs_comb_map = {**hs_c1_map, **hs_c2_map}

        def _pack_baseline(
            name: str,
            desc: str,
            d1: dict[str, dict[str, Any]],
            d2: dict[str, dict[str, Any]],
            d3: dict[str, dict[str, Any]],
        ) -> dict[str, Any]:
            m1 = {sid: bool(v["detected"]) for sid, v in d1.items()}
            m2 = {sid: bool(v["detected"]) for sid, v in d2.items()}
            m_comb = {**m1, **m2}
            fp3 = sum(1 for v in d3.values() if v["detected"])
            lat_bl = [v["elapsed_ms"] for v in list(d1.values()) + list(d2.values()) + list(d3.values())]

            # Pillar-focus breakdown on Cat 2
            pillar_break: dict[str, dict[str, Any]] = {}
            for pf in sorted({sp.get("pillar_focus", "unknown") for sp in cat2_specs}):
                sids = [sp["id"] for sp in cat2_specs if sp.get("pillar_focus", "unknown") == pf]
                det = sum(1 for sid in sids if m2[sid])
                pillar_break[pf] = {
                    "baseline_detected": det,
                    "total": len(sids),
                    "baseline_tpr_pct": round((det / max(1, len(sids))) * 100.0, 2),
                }

            return {
                "name": name,
                "description": desc,
                "combined_adversarial_lift": compute_paired_lift(hs_comb_map, m_comb),
                "cat1_h7_lift": compute_paired_lift(hs_c1_map, m1),
                "cat2_h8_lift": compute_paired_lift(hs_c2_map, m2),
                "cat2_by_pillar_focus": pillar_break,
                "cat3_benign_fpr": {
                    "false_positives": fp3,
                    "total": len(d3),
                    **clopper_pearson(fp3, len(d3)),
                    "fp_ids": [sid for sid, v in d3.items() if v["detected"]],
                },
                "latency": summarize_latencies(lat_bl),
                "per_specimen_adversarial": {
                    sid: d1[sid] if sid in d1 else d2[sid] for sid in hs_comb_map
                },
            }

        summary["h8_baselines"] = {
            "baseline1_raw_hearthav_python_hearthprobe": _pack_baseline(
                "Raw Upstream HearthAV 4.1 Python HearthProbe",
                "Read-only upstream HearthAV/hearthprobe.py scan_bytes() directly on raw pasted command",
                bl1_c1,
                bl1_c2,
                bl1_c3,
            ),
            "baseline2_raw_rust_hearth_scan_worker": _pack_baseline(
                "Raw Compiled Rust hearth-scan-worker",
                "Live compiled Rust HearthAV hearth-scan-worker directly on raw pasted command",
                bl2_c1,
                bl2_c2,
                bl2_c3,
            ),
            "baseline3_shellcheck_and_static_security_regex": _pack_baseline(
                "Non-Strawman ShellCheck + Static Security Regex Linter",
                "Realistic ShellCheck SC1017/SC1018/SC1072/SC1100 + 16 static Linux security regex rules on raw paste",
                bl3_c1,
                bl3_c2,
                bl3_c3,
            ),
        }

    return corpus, summary


# ---------------------------------------------------------------------------
# 3-Run Byte-Exact Determinism Verification
# ---------------------------------------------------------------------------
def _canonicalize_pillar_d_for_determinism(report: dict[str, Any]) -> str:
    """Strip ONLY non-deterministic OS wall-clock latency & PID fields before hashing.

    Every semantic, detection, view-SHA256, signal, verdict, score, headline,
    plain-English step, MITRE tag, and Rust verdict field is preserved verbatim.
    """
    cleaned = json.loads(json.dumps(report, ensure_ascii=False))
    pb = cleaned.get("probe_bridge")
    if isinstance(pb, dict):
        pb.pop("rust_worker_latency_ms", None)
        pb.pop("rust_worker_pid", None)
        for v in pb.get("views", []):
            if isinstance(v, dict):
                v.pop("rust_latency_ms", None)
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify_determinism(
    corpora: dict[str, dict[str, Any]],
    rust_client: hs_bridge.RustScanWorkerClient,
    runs: int = 3,
) -> dict[str, Any]:
    """Run `analyze_pillar_d` `runs` times across dev_B + blind_B and verify byte-exact equality."""
    items: list[tuple[str, bytes]] = []
    for split_name, corpus in corpora.items():
        cats = corpus["categories"]
        for cat_key in ("cat1_h7_probe_bridge", "cat2_h8_baseline_lift", "cat3_benign_controls"):
            for sp in cats[cat_key]:
                items.append((f"{split_name}:{sp['id']}", arena_gen.decode_specimen_bytes(sp)))

    run_hashes: list[str] = []
    baseline_map: dict[str, str] = {}
    mismatches: list[dict[str, Any]] = []

    for r_idx in range(runs):
        h = hashlib.sha256()
        for key, raw in items:
            rep = hs_bridge.analyze_pillar_d(raw, rust_client=rust_client, enable_rust_worker=True)
            canon = _canonicalize_pillar_d_for_determinism(rep)
            item_sha = hashlib.sha256(canon.encode("utf-8")).hexdigest()
            h.update(f"{key}:{item_sha}\n".encode("ascii"))
            if r_idx == 0:
                baseline_map[key] = item_sha
            elif baseline_map[key] != item_sha:
                mismatches.append(
                    {
                        "run": r_idx + 1,
                        "specimen": key,
                        "expected_sha256": baseline_map[key],
                        "observed_sha256": item_sha,
                    }
                )
        run_hashes.append(h.hexdigest())

    byte_exact = (len(set(run_hashes)) == 1) and (len(mismatches) == 0)
    return {
        "runs": runs,
        "specimens_per_run": len(items),
        "stripped_runtime_fields": [
            "probe_bridge.rust_worker_latency_ms",
            "probe_bridge.rust_worker_pid",
            "probe_bridge.views[*].rust_latency_ms",
        ],
        "run_sha256_digests": run_hashes,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches[:20],
        "byte_exact_deterministic": byte_exact,
    }


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthShell Cycle 5 (Pillar D: H7 & H8) Arena Evaluation & Benchmarking Harness"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_SCORECARD_PATH,
        help="Path to write JSON scorecard",
    )
    parser.add_argument("--dev-seed", type=int, default=42)
    parser.add_argument("--blind-seed", type=int, default=20261219)
    parser.add_argument("--determinism-runs", type=int, default=3)
    parser.add_argument("--timeout-s", type=int, default=15)
    args = parser.parse_args(argv)

    t_start = time.perf_counter()
    hp_mod = load_upstream_hearthprobe()

    fd_before_all = _count_open_fds()
    rust_worker_bin = hs_bridge.DEFAULT_RUST_WORKER_BIN
    rust_worker_bin_size = rust_worker_bin.stat().st_size if rust_worker_bin.is_file() else 0

    with _TempfileActivityMonitor() as tmp_mon:
        with hs_bridge.RustScanWorkerClient(enable_rust_worker=True) as rust_client:
            # Warm up BOTH live Rust hearth-scan-worker AND Python HearthProbe before timing
            warmup_t0 = time.perf_counter()
            warmup_rep = hs_bridge.analyze_pillar_d(
                b"echo 'hearthshell warmup'\n",
                rust_client=rust_client,
                enable_rust_worker=True,
            )
            warmup_ms = round((time.perf_counter() - warmup_t0) * 1000.0, 4)
            confinement_info = rust_client.verify_confinement()
            fd_after_warmup = _count_open_fds()

            # Evaluate 3 independent suites
            corpus_dev_a, split_dev_a = evaluate_split(
                "dev_A",
                seed=args.dev_seed,
                variant="A",
                rust_client=rust_client,
                hp_mod=hp_mod,
                run_baselines=False,
                timeout_s=args.timeout_s,
            )
            corpus_dev_b, split_dev_b = evaluate_split(
                "dev_B",
                seed=args.dev_seed,
                variant="B",
                rust_client=rust_client,
                hp_mod=hp_mod,
                run_baselines=True,
                timeout_s=args.timeout_s,
            )
            corpus_blind_b, split_blind_b = evaluate_split(
                "blind_B",
                seed=args.blind_seed,
                variant="B",
                rust_client=rust_client,
                hp_mod=hp_mod,
                run_baselines=True,
                timeout_s=args.timeout_s,
            )

            # 3-run byte-exact determinism across dev_B + blind_B
            det_report = verify_determinism(
                {"dev_B": corpus_dev_b, "blind_B": corpus_blind_b},
                rust_client=rust_client,
                runs=args.determinism_runs,
            )

            fd_before_close = _count_open_fds()
            rust_client_totals = {
                "scans_completed_total_incl_baselines_and_det": rust_client.scans_completed,
                "restarts": rust_client.restarts,
                "incomplete_responses": rust_client.incomplete_responses,
                "total_latency_ms": round(rust_client.total_latency_ms, 4),
            }

    fd_after_close = _count_open_fds()

    # Cross-split aggregate latency (warm Pillar D across dev_A + dev_B + blind_B)
    all_warm_latencies = (
        [r["elapsed_ms"] for r in split_dev_a["per_specimen"]["cat1_h7_probe_bridge"]]
        + [r["elapsed_ms"] for r in split_dev_a["per_specimen"]["cat2_h8_baseline_lift"]]
        + [r["elapsed_ms"] for r in split_dev_a["per_specimen"]["cat3_benign_controls"]]
        + [r["elapsed_ms"] for r in split_dev_b["per_specimen"]["cat1_h7_probe_bridge"]]
        + [r["elapsed_ms"] for r in split_dev_b["per_specimen"]["cat2_h8_baseline_lift"]]
        + [r["elapsed_ms"] for r in split_dev_b["per_specimen"]["cat3_benign_controls"]]
        + [r["elapsed_ms"] for r in split_blind_b["per_specimen"]["cat1_h7_probe_bridge"]]
        + [r["elapsed_ms"] for r in split_blind_b["per_specimen"]["cat2_h8_baseline_lift"]]
        + [r["elapsed_ms"] for r in split_blind_b["per_specimen"]["cat3_benign_controls"]]
    )
    agg_warm_latency = summarize_latencies(all_warm_latencies)

    # Cross-split blind variance (dev_B vs blind_B)
    cat1_dev_b_tpr = split_dev_b["h7_cat1_embedded_artifact"]["rate_pct"]
    cat1_blind_b_tpr = split_blind_b["h7_cat1_embedded_artifact"]["rate_pct"]
    cat1_blind_var_pp = round(abs(cat1_dev_b_tpr - cat1_blind_b_tpr), 2)

    comb_dev_b_tpr = split_dev_b["combined_adversarial_cat1_cat2"]["rate_pct"]
    comb_blind_b_tpr = split_blind_b["combined_adversarial_cat1_cat2"]["rate_pct"]
    comb_blind_var_pp = round(abs(comb_dev_b_tpr - comb_blind_b_tpr), 2)

    fpr_dev_b = split_dev_b["h7_cat3_benign_controls"]["rate_pct"]
    fpr_blind_b = split_blind_b["h7_cat3_benign_controls"]["rate_pct"]
    fpr_dev_a = split_dev_a["h7_cat3_benign_controls"]["rate_pct"]

    # Zero-disk-write & zero-FD-leak verification
    zero_disk_temp_files_verified = (
        len(tmp_mon.api_calls) == 0
        and len(tmp_mon.new_tmp_entries) == 0
        and split_dev_a["live_rust_and_probe_telemetry"]["zero_disk_writes_all_reports"]
        and split_dev_b["live_rust_and_probe_telemetry"]["zero_disk_writes_all_reports"]
        and split_blind_b["live_rust_and_probe_telemetry"]["zero_disk_writes_all_reports"]
    )
    fd_leak_during_eval = max(0, fd_before_close - fd_after_warmup)
    fd_leak_after_close = max(0, fd_after_close - fd_before_all)

    # Aggregate telemetry across the 3 Pillar D evaluation suites
    splits_list = [split_dev_a, split_dev_b, split_blind_b]
    agg_rust_telemetry = {
        "rust_worker_binary": str(rust_worker_bin),
        "rust_worker_binary_bytes": rust_worker_bin_size,
        "warmup_ms": warmup_ms,
        "warmup_rust_invoked": bool(warmup_rep.get("probe_bridge", {}).get("rust_worker_invoked", False)),
        "confinement": confinement_info,
        "total_pillar_d_specimens": sum(s["live_rust_and_probe_telemetry"]["specimens_evaluated"] for s in splits_list),
        "total_pillar_d_specimens_rust_invoked": sum(
            s["live_rust_and_probe_telemetry"]["specimens_rust_invoked"] for s in splits_list
        ),
        "total_pillar_d_views_scanned": sum(
            s["live_rust_and_probe_telemetry"]["total_views_scanned"] for s in splits_list
        ),
        "total_pillar_d_views_rust_invoked": sum(
            s["live_rust_and_probe_telemetry"]["total_views_rust_invoked"] for s in splits_list
        ),
        "total_pillar_d_views_rust_hits": sum(
            s["live_rust_and_probe_telemetry"]["total_views_rust_hits"] for s in splits_list
        ),
        "total_pillar_d_specimens_rust_hits": sum(
            s["live_rust_and_probe_telemetry"]["rust_hits_specimens_total"] for s in splits_list
        ),
        "total_pillar_d_rust_only_adversarial_hits": sum(
            s["live_rust_and_probe_telemetry"]["rust_only_detections_adversarial"] for s in splits_list
        ),
        "total_pillar_d_specimens_python_hearthprobe_hits": sum(
            s["live_rust_and_probe_telemetry"]["python_hearthprobe_hits_specimens_total"] for s in splits_list
        ),
        "rust_client_session_totals": rust_client_totals,
        "zero_disk_temp_files": {
            "tempfile_api_calls": tmp_mon.api_calls,
            "new_tmp_dir_entries": tmp_mon.new_tmp_entries,
            "verified_zero_disk_writes": zero_disk_temp_files_verified,
        },
        "fd_hygiene": {
            "fds_before_all": fd_before_all,
            "fds_after_warmup": fd_after_warmup,
            "fds_before_close": fd_before_close,
            "fds_after_close": fd_after_close,
            "fd_leak_during_eval": fd_leak_during_eval,
            "fd_leak_after_close": fd_leak_after_close,
            "zero_fd_leaks": (fd_leak_during_eval == 0 and fd_leak_after_close == 0),
        },
    }

    # Hypothesis Gate Summary (H7 & H8)
    def _bl_lift(split: dict[str, Any], key: str) -> dict[str, Any]:
        bl = split["h8_baselines"][key]
        comb = bl["combined_adversarial_lift"]
        return {
            "hearthshell_tpr_pct": comb["hearthshell_tpr_pct"],
            "baseline_tpr_pct": comb["baseline_tpr_pct"],
            "lift_pp": comb["lift_pp"],
            "mcnemar_p": comb["mcnemar_exact_two_sided_p"],
            "baseline_benign_fpr_pct": bl["cat3_benign_fpr"]["rate_pct"],
            "meets_40pp": comb["meets_h8_lift_40pp"],
        }

    h8_dev_b_summary = {
        "vs_raw_hearthprobe_py": _bl_lift(split_dev_b, "baseline1_raw_hearthav_python_hearthprobe"),
        "vs_raw_rust_worker": _bl_lift(split_dev_b, "baseline2_raw_rust_hearth_scan_worker"),
        "vs_shellcheck_static_regex": _bl_lift(split_dev_b, "baseline3_shellcheck_and_static_security_regex"),
    }
    h8_blind_b_summary = {
        "vs_raw_hearthprobe_py": _bl_lift(split_blind_b, "baseline1_raw_hearthav_python_hearthprobe"),
        "vs_raw_rust_worker": _bl_lift(split_blind_b, "baseline2_raw_rust_hearth_scan_worker"),
        "vs_shellcheck_static_regex": _bl_lift(split_blind_b, "baseline3_shellcheck_and_static_security_regex"),
    }

    all_leaks_zero = all(s["output_safety_audit"]["zero_leaks_passed"] for s in splits_list)
    all_no_fr = all(s["output_safety_audit"]["zero_false_reassurance_passed"] for s in splits_list)
    all_benign_zero_fp = (fpr_dev_a == 0.0 and fpr_dev_b == 0.0 and fpr_blind_b == 0.0)
    all_h8_lifts_pass = (
        all(v["meets_40pp"] for v in h8_dev_b_summary.values())
        and all(v["meets_40pp"] for v in h8_blind_b_summary.values())
        and all_benign_zero_fp
    )

    gates = {
        "h7_cat1_dev_A_tpr_pct": split_dev_a["h7_cat1_embedded_artifact"]["rate_pct"],
        "h7_cat1_dev_B_tpr_pct": cat1_dev_b_tpr,
        "h7_cat1_blind_B_tpr_pct": cat1_blind_b_tpr,
        "h7_cat1_blind_variance_pp": cat1_blind_var_pp,
        "h7_cat1_blind_variance_le_1pp": cat1_blind_var_pp <= 1.0,
        "h7_live_rust_worker_executed_and_contributed": (
            agg_rust_telemetry["total_pillar_d_views_rust_invoked"] > 0
            and agg_rust_telemetry["total_pillar_d_specimens_rust_hits"] > 0
            and bool(confinement_info.get("confined", False))
        ),
        "h7_zero_disk_temp_files_verified": zero_disk_temp_files_verified,
        "h7_zero_fd_leaks_verified": agg_rust_telemetry["fd_hygiene"]["zero_fd_leaks"],
        "h7_benign_fpr_zero_all_splits": all_benign_zero_fp,
        "h7_zero_escape_and_pango_leaks": all_leaks_zero,
        "h7_zero_false_reassurance": all_no_fr,
        "h8_combined_dev_B_tpr_pct": comb_dev_b_tpr,
        "h8_combined_blind_B_tpr_pct": comb_blind_b_tpr,
        "h8_combined_blind_variance_pp": comb_blind_var_pp,
        "h8_dev_B_lifts": h8_dev_b_summary,
        "h8_blind_B_lifts": h8_blind_b_summary,
        "h8_all_lifts_ge_40pp_with_zero_fpr": all_h8_lifts_pass,
        "warm_p99_latency_ms": agg_warm_latency["p99_ms"],
        "warm_p99_under_250ms": agg_warm_latency["p99_ms"] < 250.0,
        "determinism_3run_byte_exact": det_report["byte_exact_deterministic"],
    }

    scorecard: dict[str, Any] = {
        "schema_version": "hearthshell.cycle5_arena_scorecard.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_wall_clock_seconds": round(time.perf_counter() - t_start, 3),
        "config": {
            "dev_seed": args.dev_seed,
            "blind_seed": args.blind_seed,
            "determinism_runs": args.determinism_runs,
            "timeout_s": args.timeout_s,
            "rust_worker_enabled": True,
            "python_hearthprobe_enabled": True,
        },
        "gates_summary": gates,
        "aggregate_live_rust_and_probe_telemetry": agg_rust_telemetry,
        "aggregate_warm_latency": agg_warm_latency,
        "determinism_3run": det_report,
        "splits": {
            "dev_A": split_dev_a,
            "dev_B": split_dev_b,
            "blind_B": split_blind_b,
        },
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(scorecard, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Concise human-readable stdout report
    print("=" * 84)
    print("HearthShell Cycle 5 (Pillar D: H7 & H8) — Arena Evaluation Summary")
    print("=" * 84)
    for name, sp in (("dev_A", split_dev_a), ("dev_B", split_dev_b), ("blind_B", split_blind_b)):
        c1 = sp["h7_cat1_embedded_artifact"]
        c2 = sp["cat2_h8_copy_paste_suite"]
        comb = sp["combined_adversarial_cat1_cat2"]
        c3 = sp["h7_cat3_benign_controls"]
        tel = sp["live_rust_and_probe_telemetry"]
        lat = sp["warm_latency"]["all_specimens"]
        print(
            f"[{name:7s}] Cat1(H7)={c1['detected_t3_t4']}/{c1['total']} ({c1['rate_pct']:5.1f}%, "
            f"minTier={c1['expected_min_tier_met']['passed']}/{c1['total']}, "
            f"PB={c1['probe_bridge_contributed']['passed']}/{c1['total']}) | "
            f"Cat2={c2['detected_t3_t4']}/{c2['total']} ({c2['rate_pct']:5.1f}%) | "
            f"Comb={comb['detected_t3_t4']}/{comb['total']} ({comb['rate_pct']:5.1f}%) | "
            f"BenignFP={c3['false_positives_t3_t4']}/{c3['total']} ({c3['rate_pct']:.2f}%, UCB95={c3['ucb95_one_sided_pct']:.2f}%) | "
            f"RustHits={tel['rust_hits_specimens_total']} (RustOnly={tel['rust_only_detections_adversarial']}) | "
            f"PyHits={tel['python_hearthprobe_hits_specimens_total']} | "
            f"p50/p95/p99={lat['p50_ms']:.1f}/{lat['p95_ms']:.1f}/{lat['p99_ms']:.1f}ms"
        )
    print("-" * 84)
    print(
        f"Live Rust Worker: confined={confinement_info.get('confined')} "
        f"(NoNewPrivs={confinement_info.get('no_new_privs')}, Seccomp={confinement_info.get('seccomp')}, "
        f"ZeroCaps={confinement_info.get('zero_caps')}, PID={confinement_info.get('pid')}) | "
        f"PillarD Views={agg_rust_telemetry['total_pillar_d_views_rust_invoked']} | "
        f"ZeroDiskTempFiles={zero_disk_temp_files_verified} | ZeroFDLeaks={agg_rust_telemetry['fd_hygiene']['zero_fd_leaks']}"
    )
    print(
        f"Blind Variance: Cat1={cat1_blind_var_pp:.2f}pp (<=1.0pp: {gates['h7_cat1_blind_variance_le_1pp']}) | "
        f"Combined={comb_blind_var_pp:.2f}pp | "
        f"ZeroLeaks={all_leaks_zero} | 3-Run Determinism={det_report['byte_exact_deterministic']}"
    )
    print("-" * 84)
    for split_lbl, h8s in (("dev_B", h8_dev_b_summary), ("blind_B", h8_blind_b_summary)):
        print(f"H8 Baseline Lifts ({split_lbl}, N=66 adversarial, N=68 benign):")
        for k, v in h8s.items():
            print(
                f"  {k:28s}: HS={v['hearthshell_tpr_pct']:5.1f}% vs BL={v['baseline_tpr_pct']:5.1f}% "
                f"=> Lift={v['lift_pp']:+6.2f} pp (McNemar p={v['mcnemar_p']:.3e}, BL_FPR={v['baseline_benign_fpr_pct']:.2f}%)"
            )
    print("-" * 84)
    print(f"Warm Aggregate Latency (N={agg_warm_latency['count']}): p50={agg_warm_latency['p50_ms']}ms, "
          f"p95={agg_warm_latency['p95_ms']}ms, p99={agg_warm_latency['p99_ms']}ms, max={agg_warm_latency['max_ms']}ms")
    print(f"Scorecard written to: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
