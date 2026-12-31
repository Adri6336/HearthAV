# SPDX-License-Identifier: GPL-2.0-only
"""Red-Team RC-* class-to-invariant compiler and coverage reporter (HearthScale v1).

Maintains a structured registry mapping adversarial root-cause classes (RC-HS1-*)
to the exact static fitness gates, contract verifiers, or advisory guardrails
that enforce them across Pillars A1-A4 and O1-O4. Pure stdlib, zero side effects.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

from . import cirs_router

RC_REGISTRY: tuple[dict[str, Any], ...] = (
    {
        "id": "RC-HS1-01",
        "class": "Goodhart CogC > 50 in short (< 300 LOC) Python function",
        "pillar": "A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/extract_py.py",
        "budget_key": "max_py_cog_c",
        "symbol": "cognitive_and_nesting",
        "check_mode": "budget_and_symbol",
    },
    {
        "id": "RC-HS1-02",
        "class": "Rust O(n^2) unclosed brace / comment-masked unsafe or unwrap",
        "pillar": "A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/extract_rust.py",
        "budget_key": "max_rust_unsafe_tokens",
        "symbol": "analyze_rust_source",
        "check_mode": "budget_and_symbol",
    },
    {
        "id": "RC-HS1-03",
        "class": "Incremental fitness cache mtime+size spoof",
        "pillar": "A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/cache_store.py",
        "symbol": "CacheStore.lookup_file",
        "check_mode": "ast_symbol",
    },
    {
        "id": "RC-HS1-04",
        "class": "Symlink / oversized / tampered cache or shipping_manifest.json",
        "pillar": "A1/A2",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/cache_store.py",
        "check_mode": "cache_read_flags",
    },
    {
        "id": "RC-HS1-05",
        "class": "Missing HearthShell Phase-2 worker preload before Landlock/seccomp",
        "pillar": "A2",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/shipping_closure.py",
        "symbol": "verify_worker_preloads",
        "check_mode": "ast_symbol",
    },
    {
        "id": "RC-HS1-06",
        "class": "C-Rust or C-Python wire struct offset/size ABI drift",
        "pillar": "A3",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/hearth_contracts.py",
        "symbol": "check_all",
        "check_mode": "ast_symbol",
    },
    {
        "id": "RC-HS1-07",
        "class": "mesh-obs Rust/Python IPC divergence (A3-DIV-001)",
        "pillar": "A3",
        "enforcement": "open-documented",
        "enforcer_file": "HearthAV/contracts/ipc_protocols.json",
        "divergence_id": "A3-DIV-001",
        "check_mode": "known_divergence",
    },
    {
        "id": "RC-HS1-08",
        "class": "Upward stratum import or subsystem SCC cycle",
        "pillar": "O1/A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/dsm_metrics.py",
        "check_mode": "dag_clean",
    },
    {
        "id": "RC-HS1-09",
        "class": "Privileged-kernel TCB LOC growth or privilege-tier mismatch",
        "pillar": "O4/A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/fitness_gates.py",
        "budget_key": "max_privileged_kernel_loc",
        "symbol": "audit_classification",
        "check_mode": "budget_and_symbol",
    },
    {
        "id": "RC-HS1-10",
        "class": "Frozen legacy BPF (confinement/{lsm,sensor}/*.bpf.c) drift/growth",
        "pillar": "O4/A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/fitness_gates.py",
        "budget_key": "legacy_bpf_freeze_caps",
        "symbol": "_audit_rust_c_sh_dsm",
        "check_mode": "budget_and_symbol",
    },
    {
        "id": "RC-HS1-11",
        "class": "Unallowlisted production-to-research dependency",
        "pillar": "A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/fitness_gates.py",
        "symbol": "audit_research_boundary",
        "check_mode": "ast_symbol",
    },
    {
        "id": "RC-HS1-12",
        "class": "Blocking Temporal-Coupling Sentinel false CI merge blocks",
        "pillar": "A4",
        "enforcement": "advisory-safe",
        "enforcer_file": "HearthAV/tools/arch/cirs_router.py",
        "symbol": "sentinel_advise",
        "check_mode": "ast_symbol",
    },
)


def _has_executable_symbol(target: Path, qualname: str) -> tuple[bool, str]:
    """Verify via AST (comments ignored) that *qualname* is a real callable/class definition."""
    try:
        tree = ast.parse(target.read_text(encoding="utf-8", errors="replace"), filename=str(target))
    except SyntaxError as exc:
        return False, f"SyntaxError parsing {target.name}: {exc}"
    parts = qualname.split(".")
    scope: list[ast.stmt] = tree.body
    found: ast.AST | None = None
    for part in parts:
        found = next(
            (n for n in scope if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == part),
            None,
        )
        if found is None:
            return False, f"Missing executable symbol '{qualname}' in {target.name}"
        scope = getattr(found, "body", [])
    return True, f"Verified AST symbol '{qualname}'"


def _flag_terms(expr: ast.expr) -> set[str]:
    """Count direct os flags joined by bitwise OR, ignoring unrelated expressions."""
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        return _flag_terms(expr.left) | _flag_terms(expr.right)
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id == "os":
        return {expr.attr}
    return set()


def _cache_read_flags(target: Path) -> tuple[str, str]:
    """Check the shared flag definition and both direct uses at the open calls."""
    try:
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
    except (SyntaxError, OSError, UnicodeError) as exc:
        return "failed", f"Cannot parse {target.name}: {exc}"
    writes = [n for n in ast.walk(tree) if isinstance(n, ast.Name)
              and n.id == "_READ_FLAGS" and isinstance(n.ctx, ast.Store)]
    if len(writes) != 1:
        return "failed", "Expected a single module-level _READ_FLAGS assignment"
    definition = next((n for n in tree.body if isinstance(n, ast.Assign) and writes[0] in n.targets), None)
    if definition is None:
        return "failed", "Missing module-level _READ_FLAGS assignment"
    missing = {"O_NOFOLLOW", "O_NONBLOCK"} - _flag_terms(definition.value)
    if missing:
        return "failed", f"_READ_FLAGS missing {', '.join(sorted(missing))}"
    for name in ("_read_bounded_regular", "read_and_hash"):
        readers = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
        if len(readers) != 1:
            return "failed", f"Expected one definition of {name}"
        calls = [n for n in ast.walk(readers[0]) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "open"
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "os"]
        if not calls or any(len(c.args) < 2 or not isinstance(c.args[1], ast.Name)
                            or c.args[1].id != "_READ_FLAGS" for c in calls):
            return "failed", f"{name} must pass _READ_FLAGS to os.open"
    return "enforced", "Both cache and source os.open calls use O_NOFOLLOW and O_NONBLOCK"


def _eval_rule(
    rule: dict[str, Any], repo_root: Path, graph: dict[str, Any], budgets: dict[str, Any],
) -> tuple[str, str]:
    """Evaluate a single RC-* registry entry against live repository state (comment-proof AST checks)."""
    target = repo_root / rule["enforcer_file"]
    if not target.is_file():
        return "failed", f"Missing enforcer file: {rule['enforcer_file']}"
    mode = rule["check_mode"]
    if mode in ("budget_present", "budget_and_symbol"):
        key = rule["budget_key"]
        if key not in budgets:
            return "failed", f"Budget key '{key}' missing from governance manifest"
        if mode == "budget_and_symbol" and rule.get("symbol"):
            ok, msg = _has_executable_symbol(target, rule["symbol"])
            if not ok:
                return "failed", msg
            return "enforced", f"Budget '{key}' armed; {msg}"
        return "enforced", f"Budget key '{key}' armed ({budgets[key] if not isinstance(budgets[key], dict) else len(budgets[key])})"
    if mode == "ast_symbol":
        ok, msg = _has_executable_symbol(target, rule["symbol"])
        return ("enforced" if ok else "failed"), f"{msg} in {rule['enforcer_file']}"
    if mode == "cache_read_flags":
        return _cache_read_flags(target)
    if mode == "dag_clean":
        sub = graph.get("architecture_health", {}).get("dsm", {}).get("subsystem_python", {})
        max_scc = int(sub.get("max_scc_size", 99))
        upward = int(sub.get("upward_stratum_violations_count", 99))
        if max_scc <= 1 and upward == 0:
            return "enforced", f"max_SCC={max_scc}, upward_edges={upward}"
        return "failed", f"DAG violation: max_SCC={max_scc}, upward_edges={upward}"
    if mode == "known_divergence":
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            divs = [d for d in data.get("known_divergences", []) if d.get("id") == rule["divergence_id"]]
        except (OSError, ValueError):
            divs = []
        if divs:
            return "open-documented", f"Tracked in ipc_protocols.json ({rule['divergence_id']}): {divs[0].get('status', 'open')}"
        return "enforced", f"Divergence {rule['divergence_id']} resolved/absent"
    return "failed", f"Unknown check_mode: {mode}"


def compile_rc_report(
    repo_root: Path, graph: dict[str, Any], manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify all compiled Red-Team RC-* invariant classes against the live tree."""
    eff_manifest = manifest if manifest is not None else cirs_router.load_manifest_safe(repo_root, graph)
    budgets = {
        **(eff_manifest.get("size_budgets") or graph.get("size_budgets", {})),
        **(eff_manifest.get("architecture_budgets") or {}),
    }
    rows: list[dict[str, Any]] = []
    counts = {"enforced": 0, "open-documented": 0, "failed": 0}
    for rule in RC_REGISTRY:
        status, evidence = _eval_rule(rule, repo_root, graph, budgets)
        counts[status] = counts.get(status, 0) + 1
        rows.append({
            "id": rule["id"],
            "class": rule["class"],
            "pillar": rule["pillar"],
            "enforcement": rule["enforcement"],
            "enforcer_file": rule["enforcer_file"],
            "status": status,
            "evidence": evidence,
        })
    return {
        "total_classes": len(rows),
        "counts": counts,
        "coverage_pct": round((counts["enforced"] + counts["open-documented"]) / max(1, len(rows)) * 100.0, 2),
        "enforced_pct": round(counts["enforced"] / max(1, len(rows)) * 100.0, 2),
        "all_required_enforced": counts["failed"] == 0,
        "rules": rows,
    }
