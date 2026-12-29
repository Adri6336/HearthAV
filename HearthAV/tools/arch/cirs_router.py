# SPDX-License-Identifier: GPL-2.0-only
"""CIRS Tier 0-3 risk router, advisory temporal/parity sentinel, and 70/30 backtester.

Implements HearthScale v1 Pillar A4 change-impact routing over the 12-unit
4-stratum DAG, strictly advisory temporal-coupling + Regime-3 cross-language
parity warnings (never blocking, never raising), and a leak-free chronological
70/30 backtest with exact Clopper-Pearson 95% confidence intervals. Pure stdlib.
"""
from __future__ import annotations

import collections
import datetime as _dt
import fnmatch
import math
from pathlib import Path
import posixpath
import subprocess
from typing import Any

from . import dsm_metrics, manifest_loader

TIER_LABELS = {
    0: "Tier 0 (Fast-Path: Docs/Tests/Isolated Leaf)",
    1: "Tier 1 (Standard: Single-Subsystem Production)",
    2: "Tier 2 (Elevated: Multi-Subsystem or Cross-Language)",
    3: "Tier 3 (Critical: Kernel/BPF/ABI/Manifest/High-Blast)",
}
TIER3_PREFIXES = (
    "HearthAV/core/bpf/", "HearthAV/confinement/", "HearthAV/native/",
    "HearthAV/contracts/", "HearthAV/docs/subsystems/",
    "HearthAV/tools/arch/", "HearthAV/tools/audit_lab/",
    "HearthAV/core/crates/hearth-ipc/", "HearthAV/core/crates/hearth-policy/", "HearthAV/core/crates/hearth-abi/",
)
TIER3_SUFFIXES = (
    "guard.py", "events.py", "hearth_abi.h", "subsystems.json", "shipping_manifest.json",
    "hearthshell_sandbox_worker.py", "hearth-abi/src/contracts.rs", "HearthAV/tools/hearth_contracts.py",
    "HearthAV/tools/gen_docs.py", "HearthAV/tools/hearthaudit.py", "HearthAV/src/offline_rescue/recovery.py", ".policy",
)
_FAIL_CLOSED_PREFIX = "__FAIL_CLOSED__:"
BULK_DIFF_THRESHOLD = 6
HEARTH_SUBDIRS = (
    "src/", "core/", "native/", "confinement/", "contracts/", "docs/",
    "tools/", "tests/", "packaging/", "boot_rescue/", "system/",
)
CODE_SUFFIXES = {".py", ".rs", ".c", ".h", ".sh"}
BLAST_SHARE_THRESHOLD = 0.15


def _betacf(a: float, b: float, x: float) -> float:
    """Evaluate continued fraction for the regularized incomplete beta function."""
    fpmin, qab, qap, qam = 1e-300, a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 / max(fpmin, abs(1.0 - qab * x / qap))
    if 1.0 - qab * x / qap < 0.0:
        d = -d
    h = d
    for m in range(1, 200):
        m2 = 2 * m
        for aa in (
            m * (b - m) * x / ((qam + m2) * (a + m2)),
            -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2)),
        ):
            d = 1.0 + aa * d
            d = 1.0 / (d if abs(d) >= fpmin else fpmin)
            c = 1.0 + aa / (c if abs(c) >= fpmin else fpmin)
            delta = d * c
            h *= delta
            if abs(delta - 1.0) < 1e-12:
                return h
    return h


def _betainc(a: float, b: float, x: float) -> float:
    """Compute regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
        + a * math.log(x) + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def _bisect_beta_q(a: float, b: float, target: float) -> float:
    """Invert I_x(a, b) = target on [0, 1] by bisection."""
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        lo, hi = (mid, hi) if _betainc(a, b, mid) < target else (lo, mid)
    return 0.5 * (lo + hi)


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> dict[str, float | None]:
    """Compute exact two-sided Clopper-Pearson binomial confidence interval (%)."""
    if n <= 0:
        return {"low_pct": None, "high_pct": None}
    k = max(0, min(k, n))
    lo = 0.0 if k == 0 else _bisect_beta_q(float(k), float(n - k + 1), alpha / 2.0)
    hi = 1.0 if k == n else _bisect_beta_q(float(k + 1), float(n - k), 1.0 - alpha / 2.0)
    return {"low_pct": round(lo * 100.0, 2), "high_pct": round(hi * 100.0, 2)}


def load_manifest_safe(repo_root: Path, graph: dict[str, Any] | None = None) -> dict[str, Any]:
    """Load split or compiled manifest; fall back to graph subsystems if absent."""
    try:
        return manifest_loader.load_manifest(repo_root / "HearthAV")
    except (OSError, ValueError):
        if graph:
            return {"subsystems": graph.get("subsystems", []), "size_budgets": graph.get("size_budgets", {})}
        return {"subsystems": []}


def _escapes_via_dotdot(posix_rel: str) -> bool:
    """Return True if raw relative segments traverse above repo root or out of HearthAV/."""
    segs = [s for s in posix_rel.split("/") if s and s != "."]
    in_hearth, depth = bool(segs and segs[0] == "HearthAV"), 0
    for seg in segs:
        depth += -1 if seg == ".." else 1
        if depth < 0 or (in_hearth and seg == ".." and depth == 0):
            return True
    return False


def _has_ctrl_char(raw: str) -> bool:
    """Return True if raw string contains any ASCII control character (< 32 or DEL)."""
    return any(ord(c) < 32 or ord(c) == 127 for c in raw)


def normalize_repo_path(raw: str, repo_root: Path | None = None) -> str:
    """Normalize a user- or git-supplied path, returning fail-closed markers on escapes/ctrl chars."""
    if _has_ctrl_char(raw):
        safe = "".join(c if 32 <= ord(c) <= 126 else f"<0x{ord(c):02x}>" for c in raw).strip()
        return f"{_FAIL_CLOSED_PREFIX}ctrl_char:{safe}"
    text = raw.strip().replace("\\", "/")
    if not text: return ""
    if Path(text).is_absolute():
        if repo_root is None: return f"{_FAIL_CLOSED_PREFIX}abs_outside:{text}"
        try: text = Path(text).resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError: return f"{_FAIL_CLOSED_PREFIX}abs_outside:{text}"
    else:
        if _escapes_via_dotdot(text): return f"{_FAIL_CLOSED_PREFIX}traversal:{text}"
        text = posixpath.normpath(text.removeprefix("./"))
    if text == ".." or text.startswith("../"): return text
    return f"HearthAV/{text}" if text.startswith(HEARTH_SUBDIRS) else text


def compute_py_blast_map(graph: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Compute transitive dependent count and share for every Python runtime module."""
    py_mods = graph.get("python_modules", {})
    names = sorted(py_mods)
    name_set = set(names)
    adj = {m: set(py_mods[m].get("imports", [])) & name_set for m in names}
    rev = dsm_metrics.reverse_graph(adj)
    rev_reach = dsm_metrics.transitive_closure(rev)
    denom = max(1, len(names))
    return {
        "HearthAV/" + str(py_mods[m].get("rel", f"{m}.py")): {
            "module": m, "direct_fan_in": len(rev[m]),
            "transitive_dependents": len(rev_reach[m]) - 1,
            "share": (len(rev_reach[m]) - 1) / denom,
            "share_pct": round((len(rev_reach[m]) - 1) / denom * 100.0, 2),
        }
        for m in names
    }


def _build_owner_maps(graph: dict[str, Any], manifest: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """Build exact path-to-subsystem lookup tables for Python and Rust."""
    py_mods = graph.get("python_modules", {})
    py_owner: dict[str, str] = {}
    rs_owner: dict[str, str] = {}
    for sub in manifest.get("subsystems") or graph.get("subsystems", []):
        sid = str(sub.get("id", ""))
        for m in sub.get("py_modules", []):
            if m in py_mods:
                py_owner["HearthAV/" + str(py_mods[m].get("rel", f"{m}.py"))] = sid
        for rc in list(sub.get("rust_crates", [])) + list(sub.get("rust_bins", [])):
            rs_owner[rc] = sid
    return py_owner, rs_owner


def _file_subsystem(rel: str, py_owner: dict[str, str], rs_owner: dict[str, str]) -> str | None:
    """Resolve a repo-relative file path to its owning subsystem id."""
    if rel in py_owner:
        return py_owner[rel]
    if rel.startswith(("HearthAV/core/crates/", "HearthAV/core/bins/")):
        parts = rel.split("/")
        return rs_owner.get(parts[3], parts[3]) if len(parts) > 3 else None
    if rel.startswith("HearthAV/core/bpf/"):
        return "unified_core_bpf"
    if rel.startswith("HearthAV/confinement/"):
        return "legacy_kernel_confinement"
    if rel.startswith("HearthAV/docs/subsystems/") and rel.endswith(".json"):
        stem = Path(rel).stem
        return None if stem.startswith("_") else stem
    if rel.startswith(("HearthAV/tools/", "HearthAV/contracts/", "HearthAV/packaging/")):
        return "build_release_qa"
    return None


def _is_production_code(rel: str) -> bool:
    """Return True if path is production code rather than docs, tests, or assets."""
    return (
        Path(rel).suffix in CODE_SUFFIXES
        and "/tests/" not in rel
        and not rel.startswith(("HearthAV/tests/", "HearthAV/docs/", "research"))
    )


def _match_pattern(rel: str, pattern: str) -> bool:
    """Match a repo-relative path against a directory prefix or glob pattern."""
    return rel.startswith(pattern) if pattern.endswith("/") else fnmatch.fnmatch(rel, pattern)


def _regime3_components(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract Regime-3 dual-implementation definitions from manifest."""
    r3 = manifest.get("polyglot_parity_regimes", {}).get(
        "regime_3_grandfathered_dual_impl_with_differential_parity", {}
    )
    return [c for c in r3.get("components", []) if isinstance(c, dict)]


def _recommended_checks(tier: int, langs: list[str], parity_hits: list[str]) -> list[str]:
    """Assemble targeted verification commands for a routed change."""
    checks = ["python3 HearthAV/tools/gen_docs.py --check"]
    if tier >= 1 and ".py" in langs:
        checks.append("python3 -B -m unittest discover -s HearthAV/tests/docs -p 'test_*.py'")
    if ".rs" in langs:
        checks.append("(cd HearthAV/core && cargo test --workspace --locked --offline)")
    if ".c" in langs or ".h" in langs or tier == 3:
        checks.append("python3 HearthAV/tools/hearth_contracts.py --check")
    checks.extend(f"python3 -B -m unittest {s}" for s in sorted(set(parity_hits)))
    if tier == 3:
        checks.append("Independent Law 4/5 Red-Team & ADR review required")
    return checks


def _inspect_file_for_route(
    rel: str, py_owner: dict[str, str], rs_owner: dict[str, str],
    blast_map: dict[str, dict[str, Any]], r3_comps: list[dict[str, Any]],
) -> tuple[bool, list[str], dict[str, Any] | None, list[str]]:
    """Extract routing triggers for a single normalized path."""
    if rel.startswith(_FAIL_CLOSED_PREFIX) or rel == ".." or rel.startswith("../"):
        return True, [f"Unsafe or escaping path routed fail-closed to Tier 3: {rel}"], None, []
    t3, reasons, blast_hit, suites = False, [], None, []
    if rel.startswith(TIER3_PREFIXES): t3, reasons = True, [f"Critical boundary path: {rel}"]
    elif rel.endswith(TIER3_SUFFIXES): t3, reasons = True, [f"Critical contract/manifest file: {rel}"]
    elif rel.startswith("HearthAV/system/") and rel.endswith(".policy"):
        t3, reasons = True, [f"Polkit policy boundary file: {rel}"]
    blast = blast_map.get(rel)
    if blast and blast["share"] >= BLAST_SHARE_THRESHOLD:
        t3 = True
        blast_hit = {"path": rel, "share_pct": blast["share_pct"], "transitive_dependents": blast["transitive_dependents"]}
        reasons.append(f"High transitive blast radius ({blast['share_pct']}%): {rel}")
    for comp in r3_comps:
        if comp.get("parity_suite") and any(_match_pattern(rel, p) for p in comp.get("implementations", [])):
            suites.append(str(comp["parity_suite"]))
    return t3, reasons, blast_hit, suites


def route_files(
    files: list[str], graph: dict[str, Any],
    manifest: dict[str, Any] | None = None, repo_root: Path | None = None,
) -> dict[str, Any]:
    """Classify a change set into CIRS Tier 0|1|2|3 with reasons and required checks."""
    eff = manifest if manifest is not None else (
        load_manifest_safe(repo_root, graph) if repo_root else {"subsystems": graph.get("subsystems", [])}
    )
    norm_files = sorted({normalize_repo_path(f, repo_root) for f in files if f and (_has_ctrl_char(f) or f.strip())})
    blast_map = compute_py_blast_map(graph)
    py_owner, rs_owner = _build_owner_maps(graph, eff)
    r3_comps = _regime3_components(eff)

    reasons: list[str] = []
    high_blast_hits: list[dict[str, Any]] = []
    subsystems: set[str] = set()
    languages: set[str] = set()
    parity_suites: list[str] = []
    tier3_hit = False

    for rel in norm_files:
        sub = _file_subsystem(rel, py_owner, rs_owner)
        if sub:
            subsystems.add(sub)
        if Path(rel).suffix in CODE_SUFFIXES:
            languages.add(Path(rel).suffix)
        t3, r_list, b_hit, suites = _inspect_file_for_route(rel, py_owner, rs_owner, blast_map, r3_comps)
        tier3_hit = tier3_hit or t3
        reasons.extend(r_list)
        if b_hit:
            high_blast_hits.append(b_hit)
        parity_suites.extend(suites)

    if tier3_hit:
        tier = 3
    elif len(subsystems) >= 2 or len(languages) >= 2 or len(norm_files) >= BULK_DIFF_THRESHOLD:
        tier = 2
        if len(subsystems) >= 2:
            reasons.append(f"Spans {len(subsystems)} subsystems: {', '.join(sorted(subsystems))}")
        if len(languages) >= 2:
            reasons.append(f"Spans {len(languages)} languages: {', '.join(sorted(languages))}")
        if len(norm_files) >= BULK_DIFF_THRESHOLD:
            reasons.append(f"Bulk change set ({len(norm_files)} files >= {BULK_DIFF_THRESHOLD}, H11b)")
    elif any(_is_production_code(rel) for rel in norm_files):
        tier = 1
        reasons.append("Single-subsystem production code change")
    else:
        tier = 0
        reasons.append("Docs, tests, or isolated leaf asset change")

    sorted_subs, sorted_langs = sorted(subsystems), sorted(languages)
    return {
        "tier": tier, "tier_label": TIER_LABELS[tier], "files": norm_files, "reasons": reasons,
        "high_blast_hits": high_blast_hits, "subsystems": sorted_subs, "languages": sorted_langs,
        "adr_required": tier == 3 or len(sorted_subs) >= 3, "redteam_required": tier == 3,
        "recommended_checks": _recommended_checks(tier, sorted_langs, parity_suites),
    }


def _git_commits(repo_root: Path, since_days: int | None = None) -> tuple[bool, list[dict[str, Any]]]:
    """Read non-merge HearthAV/ commits via safe list-argv git log (no shell=True)."""
    if not (repo_root / ".git").exists(): return False, []
    cmd = ["git", "-C", str(repo_root), "log", "--no-merges", "--reverse", "--name-only", "--pretty=format:COMMIT|%H|%ad", "--date=short"]
    if since_days and since_days > 0: cmd.append(f"--since={(_dt.date.today() - _dt.timedelta(days=since_days)).isoformat()}")
    try: proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15, check=False)
    except (OSError, subprocess.SubprocessError): return False, []
    if proc.returncode != 0: return False, []
    commits: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT|"):
            if cur and cur["files"]:
                cur["files"] = sorted(set(cur["files"])); commits.append(cur)
            parts = line.split("|", 2)
            cur = {"sha": parts[1] if len(parts) > 1 else "", "date": parts[2] if len(parts) > 2 else "", "files": []}
        elif cur is not None and line.strip().startswith("HearthAV/") and not line.strip().startswith("HearthAV/docs/generated/"):
            cur["files"].append(line.strip())
    if cur and cur["files"]:
        cur["files"] = sorted(set(cur["files"])); commits.append(cur)
    return True, commits


def _train_coupling_rules(
    commits: list[dict[str, Any]], min_co: int = 3, min_prob: float = 0.35,
) -> dict[str, list[tuple[str, float, int]]]:
    """Build directional ROSE-style co-change rules P(b|a) from commit history."""
    f_cnt: collections.Counter[str] = collections.Counter()
    pair_cnt: collections.Counter[tuple[str, str]] = collections.Counter()
    for c in commits:
        u = c["files"]; f_cnt.update(u)
        if 2 <= len(u) <= 25:
            for i in range(len(u)): pair_cnt.update((u[i], u[j]) for j in range(i + 1, len(u)))
    rules: dict[str, list[tuple[str, float, int]]] = collections.defaultdict(list)
    for (a, b), co in pair_cnt.items():
        if co < min_co: continue
        if f_cnt[a] and co / f_cnt[a] >= min_prob: rules[a].append((b, co / f_cnt[a], co))
        if f_cnt[b] and co / f_cnt[b] >= min_prob: rules[b].append((a, co / f_cnt[b], co))
    for k in rules: rules[k].sort(key=lambda x: (-x[1], -x[2], x[0]))
    return rules


def _expand_counterparts(patterns: list[str], repo_root: Path | None) -> list[str]:
    """Expand counterpart implementation globs/dirs to concrete repo-relative files."""
    if repo_root is None: return []
    found: set[str] = set()
    for pat in patterns:
        if pat.endswith("/"):
            base = repo_root / pat.rstrip("/")
            candidates = base.rglob("*") if base.is_dir() else ()
        else:
            candidates = repo_root.glob(pat)
        found.update(fp.relative_to(repo_root).as_posix() for fp in candidates if fp.is_file() and fp.suffix in CODE_SUFFIXES)
    return sorted(found)[:12]


def _parity_warnings(norm_files: list[str], manifest: dict[str, Any], repo_root: Path | None) -> list[dict[str, Any]]:
    """Emit advisory Regime-3 cross-language parity warnings for dual implementations."""
    warnings: list[dict[str, Any]] = []
    for comp in _regime3_components(manifest):
        impls = [str(p) for p in comp.get("implementations", [])]
        matched = [p for p in impls if any(_match_pattern(f, p) for f in norm_files)]
        if not matched:
            continue
        counterparts = [p for p in impls if p not in matched]
        concrete = _expand_counterparts(counterparts, repo_root)
        targets = concrete or counterparts
        warnings.append({
            "component": comp.get("component", "unknown"),
            "edited_files": sorted(f for f in norm_files if any(_match_pattern(f, p) for p in matched)),
            "counterpart_implementations": counterparts,
            "counterpart_files": concrete,
            "counterpart_also_edited": not counterparts,
            "parity_suite": comp.get("parity_suite", ""),
            "note": f"Advisory Regime-3 parity check: {comp.get('component', '')} has a dual implementation; verify {', '.join(targets) or 'paired counterpart'} and run {comp.get('parity_suite', '')}.",
        })
    return warnings


def sentinel_advise(
    files: list[str], repo_root: Path, window_days: int = 90, min_co: int = 3,
    min_prob: float = 0.35, graph: dict[str, Any] | None = None, manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return strictly advisory temporal-coupling and Regime-3 parity warnings (never raises)."""
    try:
        eff = manifest if manifest is not None else load_manifest_safe(repo_root, graph)
        norm_files = sorted({normalize_repo_path(f, repo_root) for f in files if f and f.strip()})
        parity = _parity_warnings(norm_files, eff, repo_root)
        git_ok, commits = _git_commits(repo_root, since_days=window_days)
        coupling: list[dict[str, Any]] = []
        if git_ok and commits:
            rules = _train_coupling_rules(commits, min_co=min_co, min_prob=min_prob)
            edited = set(norm_files)
            for src in norm_files:
                sugs = [{"partner": p, "prob": round(pr, 3), "co_changes": co} for p, pr, co in rules.get(src, []) if p not in edited][:3]
                if sugs:
                    coupling.append({"source": src, "suggestions": sugs})
        return {
            "advisory_only": True, "exit_code": 0, "window_days": window_days,
            "git_available": git_ok, "commits_analyzed": len(commits),
            "files": norm_files, "parity_warnings": parity, "coupling_warnings": coupling,
        }
    except Exception as exc:  # pragma: no cover - strict advisory-only guarantee
        return {
            "advisory_only": True, "exit_code": 0, "window_days": window_days, "git_available": False,
            "commits_analyzed": 0, "files": list(files), "parity_warnings": [], "coupling_warnings": [], "error": str(exc),
        }


def _eval_sentinel_split(rules: dict[str, list[tuple[str, float, int]]], test_commits: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate top-3 Sentinel recommendations on held-out multi-file commits."""
    opps = hits = preds_total = tp_total = 0
    for c in test_commits:
        files = c["files"]
        seeded = [f for f in files if len(files) >= 2 and f in rules]
        preds = [p for p, _, _ in rules[seeded[0]][:3]] if seeded else []
        if not preds: continue
        opps += 1; preds_total += len(preds)
        tp = len(set(preds) & (set(files) - {seeded[0]}))
        tp_total += tp; hits += int(tp > 0)
    return {
        "train_rule_files": len(rules), "test_opportunities": opps, "hits_at_3": hits,
        "true_positives": tp_total, "total_predictions": preds_total,
        "hit_at_3_pct": round(hits / max(1, opps) * 100.0, 2) if opps else 0.0,
        "hit_at_3_ci95": clopper_pearson_ci(hits, opps),
        "prec_at_3_pct": round(tp_total / max(1, preds_total) * 100.0, 2) if preds_total else 0.0,
        "prec_at_3_ci95": clopper_pearson_ci(tp_total, preds_total),
    }


def backtest_router_and_sentinel(
    repo_root: Path, graph: dict[str, Any], manifest: dict[str, Any] | None = None,
    min_co: int = 3, min_prob: float = 0.35,
) -> dict[str, Any]:
    """Run leak-free 70/30 chronological backtest for CIRS routing and Sentinel."""
    eff = manifest if manifest is not None else load_manifest_safe(repo_root, graph)
    git_ok, commits = _git_commits(repo_root, since_days=None)
    if not git_ok or len(commits) < 2:
        return {
            "git_available": git_ok, "total_commits": len(commits), "train_commits": 0, "test_commits": 0,
            "hr_recall_pct": 0.0, "xlang_recall_pct": 0.0, "fast_path_t01_pct": 0.0,
            "sentinel_hit_at_3_pct": 0.0, "sentinel_prec_at_3_pct": 0.0,
            "h11_pass": False, "h12_blocking_pass": False, "h12b_advisory_pass": False,
        }
    split = int(len(commits) * 0.70)
    train, test = commits[:split], commits[split:]
    rules = _train_coupling_rules(train, min_co=min_co, min_prob=min_prob)
    tiers: collections.Counter[int] = collections.Counter()
    hr_tot = hr_hit = xl_tot = xl_hit = 0
    for c in test:
        files = c["files"]
        tier = int(route_files(files, graph, manifest=eff)["tier"])
        tiers[tier] += 1
        is_xl = len({Path(f).suffix for f in files if Path(f).suffix in {".py", ".rs", ".c", ".h"}}) >= 2
        is_hr = is_xl or len(files) >= 6 or any("bpf" in f or "guard.py" in f for f in files)
        hr_tot += int(is_hr); hr_hit += int(is_hr and tier >= 2)
        xl_tot += int(is_xl); xl_hit += int(is_xl and tier >= 2)
    n_test, fast_t01 = max(1, len(test)), tiers[0] + tiers[1]
    hr_pct = round(hr_hit / max(1, hr_tot) * 100.0, 2) if hr_tot else 100.0
    xl_pct = round(xl_hit / max(1, xl_tot) * 100.0, 2) if xl_tot else 100.0
    fast_pct = round(fast_t01 / n_test * 100.0, 2)
    sent = _eval_sentinel_split(rules, test)
    return {
        "git_available": True, "total_commits": len(commits), "train_commits": len(train), "test_commits": len(test),
        "train_date_range": [train[0]["date"], train[-1]["date"]], "test_date_range": [test[0]["date"], test[-1]["date"]],
        "tier_counts": {f"tier_{k}": tiers[k] for k in range(4)},
        "tier_pct": {f"tier_{k}": round(tiers[k] / n_test * 100.0, 2) for k in range(4)},
        "hr_caught": hr_hit, "hr_total": hr_tot, "hr_recall_pct": hr_pct, "hr_recall_ci95": clopper_pearson_ci(hr_hit, hr_tot),
        "xlang_caught": xl_hit, "xlang_total": xl_tot, "xlang_recall_pct": xl_pct, "xlang_recall_ci95": clopper_pearson_ci(xl_hit, xl_tot),
        "fast_path_t01_count": fast_t01, "fast_path_t01_pct": fast_pct, "fast_path_t01_ci95": clopper_pearson_ci(fast_t01, len(test)),
        "sentinel_hit_at_3_pct": sent["hit_at_3_pct"], "sentinel_prec_at_3_pct": sent["prec_at_3_pct"], "sentinel_details": sent,
        "h11_pass": hr_pct >= 90.0 and xl_pct == 100.0 and fast_pct >= 25.0,
        "h12_blocking_pass": sent["prec_at_3_pct"] >= 60.0, "h12b_advisory_pass": sent["hit_at_3_pct"] >= 25.0,
    }
