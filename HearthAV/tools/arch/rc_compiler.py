# SPDX-License-Identifier: GPL-2.0-only
"""Red-Team RC-* class-to-invariant compiler and coverage reporter (HearthScale v1).

Maintains a structured registry mapping adversarial root-cause classes (RC-HS1-*)
to the exact static fitness gates, contract verifiers, or advisory guardrails
that enforce them across Pillars A1-A4 and O1-O4. Pure stdlib, zero side effects.
"""
from __future__ import annotations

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
        "check_mode": "budget_present",
    },
    {
        "id": "RC-HS1-02",
        "class": "Rust O(n^2) unclosed brace / comment-masked unsafe or unwrap",
        "pillar": "A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/extract_rust.py",
        "budget_key": "max_rust_unsafe_tokens",
        "check_mode": "budget_present",
    },
    {
        "id": "RC-HS1-03",
        "class": "Incremental fitness cache mtime+size spoof",
        "pillar": "A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/cache_store.py",
        "needle": "sha256",
        "check_mode": "file_contains",
    },
    {
        "id": "RC-HS1-04",
        "class": "Symlink / oversized / tampered cache or shipping_manifest.json",
        "pillar": "A1/A2",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/cache_store.py",
        "needle": "O_NOFOLLOW",
        "check_mode": "file_contains",
    },
    {
        "id": "RC-HS1-05",
        "class": "Missing HearthShell Phase-2 worker preload before Landlock/seccomp",
        "pillar": "A2",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/shipping_closure.py",
        "needle": "verify_worker_preloads",
        "check_mode": "file_contains",
    },
    {
        "id": "RC-HS1-06",
        "class": "C-Rust or C-Python wire struct offset/size ABI drift",
        "pillar": "A3",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/hearth_contracts.py",
        "needle": "check_all",
        "check_mode": "file_contains",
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
        "check_mode": "budget_present",
    },
    {
        "id": "RC-HS1-10",
        "class": "Frozen legacy BPF (confinement/{lsm,sensor}/*.bpf.c) drift/growth",
        "pillar": "O4/A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/fitness_gates.py",
        "budget_key": "legacy_bpf_freeze_caps",
        "check_mode": "budget_present",
    },
    {
        "id": "RC-HS1-11",
        "class": "Unallowlisted production-to-research dependency",
        "pillar": "A1",
        "enforcement": "blocking",
        "enforcer_file": "HearthAV/tools/arch/fitness_gates.py",
        "needle": "audit_research_boundary",
        "check_mode": "file_contains",
    },
    {
        "id": "RC-HS1-12",
        "class": "Blocking Temporal-Coupling Sentinel false CI merge blocks",
        "pillar": "A4",
        "enforcement": "advisory-safe",
        "enforcer_file": "HearthAV/tools/arch/cirs_router.py",
        "needle": '"exit_code": 0',
        "check_mode": "file_contains",
    },
)


def _eval_rule(
    rule: dict[str, Any], repo_root: Path, graph: dict[str, Any], budgets: dict[str, Any],
) -> tuple[str, str]:
    """Evaluate a single RC-* registry entry against live repository state."""
    target = repo_root / rule["enforcer_file"]
    if not target.is_file():
        return "failed", f"Missing enforcer file: {rule['enforcer_file']}"
    mode = rule["check_mode"]
    if mode == "budget_present":
        key = rule["budget_key"]
        if key in budgets:
            return "enforced", f"Budget key '{key}' armed ({budgets[key] if not isinstance(budgets[key], dict) else len(budgets[key])})"
        return "failed", f"Budget key '{key}' missing from governance manifest"
    if mode == "file_contains":
        text = target.read_text(encoding="utf-8", errors="replace")
        needle = rule["needle"]
        if needle in text:
            return "enforced", f"Found invariant marker '{needle}' in {rule['enforcer_file']}"
        return "failed", f"Missing invariant marker '{needle}' in {rule['enforcer_file']}"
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
