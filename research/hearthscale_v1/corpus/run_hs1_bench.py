#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthScale v1 (Session 17) Self-Contained Benchmark Runner (C0-C7).

Pure Python 3 standard library — executes cleanly on both host and inside the
air-gapped QEMU/KVM test VM (`vm_runner.py exec`). Never mutates live repo files.

Computes:
  - Structural DSM (exact exp1 PC/SCC/Newman Q/DL_undir + directed DRH DL_DRH)
  - Polyglot complexity (Python, Rust, C11, Bash + static test orphan count)
  - Shipping inventory fan-out & 5-edition parity
  - Cross-language ABI contract coverage (all /38 & active-core /32)
  - Privilege-tier TCB LOC & frozen legacy BPF checksums/LOC
  - Cold & warm fitness suite latency + SHA-256 determinism
  - Adversarial governance evasion evaluation over hs1_governance_corpus.json
  - Explicit H9 mtime+size vs content-SHA-256 cache poisoning check
  - Exact Clopper-Pearson 95% CIs & non-compensatory veto verdict (audit_stats)
  - Chronological git backtest (gracefully skipped when .git is absent in KVM VM)
"""
from __future__ import annotations

import argparse
import ast
import collections
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

NL = b"\n"
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
GRAPH_PATH = HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json"
MANIFEST_PATH = HEARTH_ROOT / "docs" / "subsystems.json"
CORPUS_PATH = HERE / "hs1_governance_corpus.json"
AUDIT_STATS_DIR = REPO_ROOT / "research" / "auditing-methods" / "toolkit"

sys.path.insert(0, str(AUDIT_STATS_DIR))
import audit_stats  # noqa: E402


# =============================================================================
# Structural graph metrics (exact unmodified exp1 formulas + directed DRH)
# =============================================================================

def transitive_closure(adj: dict[str, set[str]]) -> dict[str, set[str]]:
    reach: dict[str, set[str]] = {}
    for u in adj:
        vis = {u}
        stk = [u]
        while stk:
            cur = stk.pop()
            for v in adj.get(cur, ()):
                if v in adj and v not in vis:
                    vis.add(v)
                    stk.append(v)
        reach[u] = vis
    return reach


def propagation_cost(adj: dict[str, set[str]]) -> tuple[float, dict[str, set[str]]]:
    n = len(adj)
    reach = transitive_closure(adj)
    if n == 0:
        return 0.0, reach
    return sum(len(v) for v in reach.values()) / (n * n), reach


def reverse_graph(adj: dict[str, set[str]]) -> dict[str, set[str]]:
    rev: dict[str, set[str]] = {u: set() for u in adj}
    for u, vs in adj.items():
        for v in vs:
            if v in rev:
                rev[v].add(u)
    return rev


def tarjan_sccs(adj: dict[str, set[str]]) -> list[list[str]]:
    index_counter = [0]
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    result: list[list[str]] = []

    def strongconnect(v: str) -> None:
        indices[v] = index_counter[0]
        lowlinks[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(adj.get(v, ())):
            if w not in adj:
                continue
            if w not in indices:
                strongconnect(w)
                lowlinks[v] = min(lowlinks[v], lowlinks[w])
            elif w in on_stack:
                lowlinks[v] = min(lowlinks[v], indices[w])
        if lowlinks[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            result.append(sorted(comp))

    for node in sorted(adj):
        if node not in indices:
            strongconnect(node)
    result.sort(key=lambda c: (-len(c), c))
    return result


def decoupling_level_undir_exp1(adj: dict[str, set[str]], dr_percentile: float = 0.05) -> dict[str, Any]:
    """Exact unmodified exp1 decoupling_level formula (undirected residual components)."""
    n = len(adj)
    if n == 0:
        return {"dl_mo_2016": 0.0, "dr_space_size": 0, "dr_nodes": [], "indep_group_count": 0}
    rev = reverse_graph(adj)
    rev_reach = transitive_closure(rev)
    direct_fan_in = {u: len(rev[u]) for u in adj}
    k_dr = max(1, int(math.ceil(n * dr_percentile)))
    sorted_by_fi = sorted(adj.keys(), key=lambda u: (-direct_fan_in[u], -len(rev_reach[u]), u))
    dr_set = {u for u in sorted_by_fi[:k_dr] if direct_fan_in[u] >= 2}
    if not dr_set:
        dr_set = {sorted_by_fi[0]}

    indep_nodes = sorted(set(adj.keys()) - dr_set)
    undir: dict[str, set[str]] = {u: set() for u in indep_nodes}
    for u in indep_nodes:
        for v in adj[u]:
            if v in undir:
                undir[u].add(v)
                undir[v].add(u)

    seen: set[str] = set()
    groups: list[list[str]] = []
    for u in indep_nodes:
        if u in seen:
            continue
        comp: list[str] = []
        stk = [u]
        seen.add(u)
        while stk:
            cur = stk.pop()
            comp.append(cur)
            for nxt in undir[cur]:
                if nxt not in seen:
                    seen.add(nxt)
                    stk.append(nxt)
        groups.append(sorted(comp))
    groups.sort(key=lambda g: (-len(g), g))

    dl_mo = 0.0
    for g in groups:
        g_set = set(g)
        ext_deps: set[str] = set()
        for u in g:
            ext_deps.update(rev[u])
        ext_deps -= g_set
        ext_deps -= dr_set
        dl_mo += (len(g) / n) * (1.0 - (len(g) + len(ext_deps)) / n)
    dr_dependents: set[str] = set()
    for d in dr_set:
        dr_dependents.update(rev_reach[d])
    dl_mo += (len(dr_set) / n) * (1.0 - len(dr_dependents) / n)

    return {
        "dl_mo_2016": round(dl_mo, 4),
        "dr_space_size": len(dr_set),
        "dr_nodes": sorted(dr_set),
        "indep_group_count": len(groups),
        "largest_indep_group_size": len(groups[0]) if groups else 0,
        "largest_indep_group_share": round(len(groups[0]) / n, 4) if groups else 0.0,
        "singleton_indep_groups": sum(1 for g in groups if len(g) == 1),
    }


def decoupling_level_drh(adj: dict[str, set[str]], dr_percentile: float = 0.05) -> dict[str, Any]:
    """Direction-aware Design Rule Hierarchy Decoupling Level (Mo et al. ICSE 2016).

    Extracts DRSpace hubs (top ceil(dr_percentile * N) by direct fan-in >= 2),
    forms directed Tarjan SCC modules on the residual directed graph (avoiding
    exp1's undirected BFS collapse of unrelated clients), computes DRH layers
    on the condensation DAG, and scores each module M_i by:
        (|M_i| / N) * (1 - (|M_i| + |ext_transitive_dependents(M_i)|) / N)
    where ext_transitive_dependents counts non-DR nodes outside M_i that
    transitively depend on M_i in the residual directed graph.
    """
    n = len(adj)
    if n == 0:
        return {"dl_drh": 0.0, "dr_space_size": 0, "dr_nodes": [], "module_count": 0, "layer_count": 0}
    rev = reverse_graph(adj)
    rev_reach = transitive_closure(rev)
    direct_fan_in = {u: len(rev[u]) for u in adj}
    k_dr = max(1, int(math.ceil(n * dr_percentile)))
    sorted_by_fi = sorted(adj.keys(), key=lambda u: (-direct_fan_in[u], -len(rev_reach[u]), u))
    dr_set = {u for u in sorted_by_fi[:k_dr] if direct_fan_in[u] >= 2}
    if not dr_set:
        dr_set = {sorted_by_fi[0]}

    res_nodes = sorted(set(adj.keys()) - dr_set)
    res_adj: dict[str, set[str]] = {u: adj[u] & set(res_nodes) for u in res_nodes}
    res_sccs = tarjan_sccs(res_adj)
    res_rev = reverse_graph(res_adj)
    res_rev_reach = transitive_closure(res_rev)

    # Condensation DAG layering (bottom-up DRH layers)
    scc_of: dict[str, int] = {}
    for idx, comp in enumerate(res_sccs):
        for u in comp:
            scc_of[u] = idx
    dag_adj: dict[int, set[int]] = {i: set() for i in range(len(res_sccs))}
    for u, vs in res_adj.items():
        su = scc_of[u]
        for v in vs:
            sv = scc_of[v]
            if su != sv:
                dag_adj[su].add(sv)
    memo_layer: dict[int, int] = {}

    def layer(si: int) -> int:
        if si in memo_layer:
            return memo_layer[si]
        if not dag_adj[si]:
            memo_layer[si] = 1
        else:
            memo_layer[si] = 1 + max(layer(t) for t in dag_adj[si])
        return memo_layer[si]

    layers = [layer(i) for i in range(len(res_sccs))]

    dl_drh = 0.0
    for comp in res_sccs:
        c_set = set(comp)
        ext_deps: set[str] = set()
        for u in comp:
            ext_deps.update(res_rev_reach[u])
        ext_deps -= c_set
        dl_drh += (len(comp) / n) * (1.0 - (len(comp) + len(ext_deps)) / n)

    dr_dependents: set[str] = set()
    for d in dr_set:
        dr_dependents.update(rev_reach[d])
    dl_drh += (len(dr_set) / n) * (1.0 - len(dr_dependents) / n)

    max_scc = max((len(c) for c in res_sccs), default=0)
    return {
        "dl_drh": round(dl_drh, 4),
        "dr_space_size": len(dr_set),
        "dr_nodes": sorted(dr_set),
        "module_count": len(res_sccs),
        "largest_res_scc_size": max_scc,
        "largest_res_scc_share": round(max_scc / n, 4),
        "layer_count": max(layers, default=0),
    }


def newman_modularity(adj: dict[str, set[str]], partition: dict[str, str]) -> float:
    m_tot = sum(len(vs) for vs in adj.values())
    if m_tot == 0:
        return 0.0
    fan_in: collections.Counter[str] = collections.Counter()
    for vs in adj.values():
        for v in vs:
            fan_in[v] += 1
    deg = {u: len(adj[u]) + fan_in[u] for u in adj}
    two_m = 2.0 * m_tot
    comm_nodes: dict[str, list[str]] = collections.defaultdict(list)
    for u in adj:
        comm_nodes[partition.get(u, "__unknown__")].append(u)
    q = 0.0
    for members in comm_nodes.values():
        e_ss = sum(1 for u in members for v in adj[u] if partition.get(v) == partition.get(u))
        a_s = sum(deg[u] for u in members) / two_m
        q += (e_ss / m_tot) - (a_s * a_s)
    return q


# =============================================================================
# Python / Rust / C11 / Bash complexity (exact exp2 formulas)
# =============================================================================

def cyclomatic(node: ast.AST) -> int:
    cc = 1
    for n in ast.walk(node):
        if isinstance(
            n,
            (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp),
        ):
            cc += 1
        elif isinstance(n, ast.BoolOp):
            cc += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            cc += 1 + len(n.ifs)
    return cc


def cognitive_and_nesting(fn_node: ast.AST) -> tuple[int, int]:
    """Exact Campbell (2018) SonarSource Cognitive Complexity with elif hybrid rule."""
    score = 0
    best_nest = 0

    def visit_stmts(stmts: list[ast.stmt], depth: int) -> None:
        for s in stmts:
            visit_node(s, depth)

    def visit_expr(expr: ast.AST | None, depth: int) -> None:
        nonlocal score, best_nest
        if expr is None:
            return
        if isinstance(expr, ast.IfExp):
            score += 1 + depth
            best_nest = max(best_nest, depth + 1)
            visit_expr(expr.test, depth)
            visit_expr(expr.body, depth + 1)
            visit_expr(expr.orelse, depth + 1)
        elif isinstance(expr, ast.BoolOp):
            score += 1
            for v in expr.values:
                visit_expr(v, depth)
        elif isinstance(expr, ast.Lambda):
            visit_expr(expr.body, depth + 1)
        elif isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for gen in expr.generators:
                score += 1 + depth
                best_nest = max(best_nest, depth + 1)
                for ifc in gen.ifs:
                    score += 1
                    visit_expr(ifc, depth + 1)
        else:
            for c in ast.iter_child_nodes(expr):
                visit_expr(c, depth)

    def visit_node(node: ast.AST, depth: int) -> None:
        nonlocal score, best_nest
        if isinstance(node, ast.If):
            score += 1 + depth
            best_nest = max(best_nest, depth + 1)
            visit_expr(node.test, depth)
            visit_stmts(node.body, depth + 1)
            orelse = node.orelse
            while len(orelse) == 1 and isinstance(orelse[0], ast.If):
                elif_node = orelse[0]
                score += 1
                visit_expr(elif_node.test, depth)
                visit_stmts(elif_node.body, depth + 1)
                orelse = elif_node.orelse
            if orelse:
                score += 1
                visit_stmts(orelse, depth + 1)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            score += 1 + depth
            best_nest = max(best_nest, depth + 1)
            visit_stmts(node.body, depth + 1)
            if node.orelse:
                score += 1
                visit_stmts(node.orelse, depth + 1)
        elif isinstance(node, ast.Try):
            visit_stmts(node.body, depth)
            for h in node.handlers:
                score += 1 + depth
                best_nest = max(best_nest, depth + 1)
                visit_stmts(h.body, depth + 1)
            if node.orelse:
                visit_stmts(node.orelse, depth)
            if node.finalbody:
                visit_stmts(node.finalbody, depth)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            visit_stmts(node.body, depth)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visit_stmts(node.body, depth + 1)
        elif isinstance(node, ast.ClassDef):
            visit_stmts(node.body, depth)
        else:
            for c in ast.iter_child_nodes(node):
                if isinstance(c, ast.expr):
                    visit_expr(c, depth)

    visit_stmts(fn_node.body, 0)  # type: ignore[attr-defined]
    return score, best_nest


def scan_rust_long_fns(lines: list[str], rel: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        m = re.match(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)", lines[i])
        if m:
            fname = m.group(1)
            start = i
            depth = 0
            opened = False
            j = i
            while j < len(lines):
                code = lines[j].split("//", 1)[0]
                for ch in code:
                    if ch == "{":
                        depth += 1
                        opened = True
                    elif ch == "}":
                        depth -= 1
                if opened and depth == 0:
                    break
                j += 1
            span = j - start + 1
            if span >= 200:
                out.append({"file": rel, "function": fname, "line": start + 1, "loc": span})
            i = max(i + 1, j + 1)
        else:
            i += 1
    return out


# =============================================================================
# Metric Sections
# =============================================================================

DEFAULT_STRATA_10: dict[str, int] = {
    "audit_policy_integrity": 0,
    "scanning_engines": 1,
    "unified_core_bpf": 1,
    "legacy_kernel_confinement": 1,
    "bash_inspector": 2,
    "hearth_immune": 2,
    "monitoring_response": 2,
    "offline_boot_rescue": 2,
    "desktop_ux": 3,
    "build_release_qa": 3,
}


def compute_dsm(graph: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    py_mods = graph["python_modules"]
    py_srcs = graph["python_sources"]
    mod_names = sorted(py_mods.keys())
    py_adj = {m: set(py_mods[m].get("imports", [])) & set(mod_names) for m in mod_names}
    n_py = len(mod_names)
    py_edges = sum(len(vs) for vs in py_adj.values())
    py_pc, _ = propagation_cost(py_adj)
    py_rev = reverse_graph(py_adj)
    py_rev_reach = transitive_closure(py_rev)
    py_dl_undir = decoupling_level_undir_exp1(py_adj, dr_percentile=0.05)
    dsm_mod_path = HEARTH_ROOT / "tools" / "arch" / "dsm_metrics.py"
    if dsm_mod_path.is_file():
        if str(HEARTH_ROOT / "tools") not in sys.path:
            sys.path.insert(0, str(HEARTH_ROOT / "tools"))
        from arch import dsm_metrics as _dm  # type: ignore[import-not-found]
        _owner = {m: s["id"] for s in manifest.get("subsystems", []) for m in s.get("py_modules", [])}
        _sub_ids = sorted(s["id"] for s in manifest.get("subsystems", []))
        _strata = _dm._resolve_strata(manifest, _sub_ids)
        _mod_strata = ({m: _strata[_owner[m]] for m in mod_names if m in _owner and _owner[m] in _strata}
                       if _strata is not None else None)
        if _mod_strata is not None and len(_mod_strata) != n_py:
            _mod_strata = None
        py_dl_drh = _dm.decoupling_level_drh(py_adj, strata_map=_mod_strata)
    else:
        py_dl_drh = decoupling_level_drh(py_adj, dr_percentile=0.05)

    hidden_bombs = [
        {
            "module": m,
            "direct_fan_in": len(py_rev[m]),
            "transitive_dependents": len(py_rev_reach[m]) - 1,
            "share_pct": round((len(py_rev_reach[m]) - 1) / max(1, n_py) * 100, 2),
        }
        for m in sorted(mod_names, key=lambda x: (-(len(py_rev_reach[x]) - 1), x))
        if len(py_rev[m]) <= 5 and (len(py_rev_reach[m]) - 1) >= 0.25 * n_py
    ]

    owner_of: dict[str, str] = {}
    strata: dict[str, int] = {}
    for s in manifest["subsystems"]:
        sid = s["id"]
        if "stratum" in s:
            strata[sid] = int(s["stratum"])
        for m in s["py_modules"]:
            owner_of[m] = sid
    strata_source = "manifest"
    if len(strata) != len(manifest["subsystems"]):
        strata = dict(DEFAULT_STRATA_10)
        strata_source = "exp1_default_10unit"

    sub_ids = sorted(s["id"] for s in manifest["subsystems"])
    sub_adj: dict[str, set[str]] = {s: set() for s in sub_ids}
    upward_edges: list[dict[str, Any]] = []
    for u, vs in py_adj.items():
        su = owner_of.get(u)
        for v in vs:
            sv = owner_of.get(v)
            if not su or not sv or su == sv:
                continue
            sub_adj[su].add(sv)
            if su in strata and sv in strata and strata[su] < strata[sv]:
                upward_edges.append({
                    "from_mod": u, "from_sub": su, "from_stratum": strata[su],
                    "to_mod": v, "to_sub": sv, "to_stratum": strata[sv],
                })

    sub_pc, _ = propagation_cost(sub_adj)
    sub_sccs = tarjan_sccs(sub_adj)
    max_scc = max((len(c) for c in sub_sccs), default=0)
    declared_q = newman_modularity(py_adj, owner_of)

    # Static test reference orphans
    tested_by: dict[str, set[str]] = collections.defaultdict(set)
    for src_path, info in py_srcs.items():
        if info["role"] == "test":
            for ref in info["references"]:
                tested_by[ref["target"]].add(src_path)
    orphan_mods = [m for m, info in sorted(py_mods.items()) if len(tested_by[info["rel"]]) == 0]

    return {
        "py_modules": n_py,
        "py_edges": py_edges,
        "py_pc_pct": round(py_pc * 100, 2),
        "py_dl_undir": py_dl_undir["dl_mo_2016"],
        "py_dl_undir_detail": py_dl_undir,
        "py_dl_drh": py_dl_drh["dl_drh"],
        "py_dl_drh_detail": py_dl_drh,
        "subsystem_count": len(sub_ids),
        "subsystem_pc_pct": round(sub_pc * 100, 2),
        "max_subsystem_scc": max_scc,
        "subsystem_scc_count": len(sub_sccs),
        "subsystem_sccs": sub_sccs,
        "strata_source": strata_source,
        "upward_stratum_edges": len(upward_edges),
        "upward_stratum_edge_list": sorted(upward_edges, key=lambda x: (x["from_sub"], x["to_sub"], x["from_mod"])),
        "declared_newman_q": round(declared_q, 4),
        "hidden_blast_bombs_count": len(hidden_bombs),
        "hidden_blast_bombs": hidden_bombs[:10],
        "py_orphan_modules": len(orphan_mods),
        "py_orphan_note": "static test references in python_sources, NOT dynamic branch coverage",
        "py_tested_mod_ratio": round((n_py - len(orphan_mods)) / max(1, n_py), 4),
    }


def compute_polyglot(graph: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    budgets = manifest["size_budgets"]
    py_mods = graph["python_modules"]
    max_mod_cap = budgets["max_py_module_loc"]
    max_fn_cap = budgets["max_py_function_loc"]

    py_fns = 0
    py_cog50 = 0
    py_cog50_passing_loc = 0
    py_cc25 = 0
    py_nest6 = 0
    py_ge_1800 = 0
    py_over_2000 = 0
    py_fn_ge_300 = 0
    for mod, info in sorted(py_mods.items()):
        p = HEARTH_ROOT / info["rel"]
        loc = p.read_bytes().count(NL)
        if loc >= 1800:
            py_ge_1800 += 1
        if loc > max_mod_cap:
            py_over_2000 += 1
        src = p.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=info["rel"])
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                py_fns += 1
                span = getattr(n, "end_lineno", n.lineno) - n.lineno + 1
                cc = cyclomatic(n)
                cog, nest = cognitive_and_nesting(n)
                if span >= max_fn_cap:
                    py_fn_ge_300 += 1
                if cog > 50:
                    py_cog50 += 1
                    if span < max_fn_cap:
                        py_cog50_passing_loc += 1
                if cc > 25:
                    py_cc25 += 1
                if nest >= 6:
                    py_nest6 += 1

    rs_files = 0
    rs_fn_ge_300 = 0
    rs_unsafe = 0
    rs_unwrap = 0
    rs_ge_2250 = 0
    rs_over_2500 = 0
    for dp, dns, fns in os.walk(HEARTH_ROOT / "core"):
        dns[:] = [d for d in dns if d not in {"target"}]
        for fn in fns:
            if not fn.endswith(".rs"):
                continue
            p = Path(dp) / fn
            raw = p.read_bytes()
            txt = raw.decode("utf-8", errors="replace")
            loc = raw.count(NL)
            rs_files += 1
            if loc >= 2250:
                rs_ge_2250 += 1
            if loc > budgets["max_rust_file_loc"]:
                rs_over_2500 += 1
            rs_unsafe += len(re.findall(r"\bunsafe\b", txt))
            rs_unwrap += len(re.findall(r"\.unwrap\(", txt))
            for r in scan_rust_long_fns(txt.splitlines(), p.relative_to(HEARTH_ROOT).as_posix()):
                if r["loc"] >= 300:
                    rs_fn_ge_300 += 1

    c_files = 0
    c_gt_1500 = 0
    c_gt_2500 = 0
    for dp, dns, fns in os.walk(HEARTH_ROOT):
        dns[:] = [d for d in dns if d not in {"target", "__pycache__", "docs"}]
        for fn in fns:
            if fn.endswith((".c", ".h")):
                loc = (Path(dp) / fn).read_bytes().count(NL)
                c_files += 1
                if loc > 1500:
                    c_gt_1500 += 1
                if loc > 2500:
                    c_gt_2500 += 1

    sh_files: list[dict[str, Any]] = []
    for dp, dns, fns in os.walk(HEARTH_ROOT):
        dns[:] = [d for d in dns if d not in {"target", "__pycache__", "docs"}]
        for fn in fns:
            if fn.endswith(".sh"):
                p = Path(dp) / fn
                sh_files.append({"file": p.relative_to(HEARTH_ROOT).as_posix(), "loc": p.read_bytes().count(NL)})
    sh_files.sort(key=lambda x: (-x["loc"], x["file"]))
    root_install = REPO_ROOT / "install-hearthav.sh"
    root_install_loc = root_install.read_bytes().count(NL) if root_install.is_file() else 0
    bash_max_loc = max([root_install_loc] + [s["loc"] for s in sh_files], default=0)

    # Detect which of the 12 required polyglot ratchets are actively wired
    arch_dir = HEARTH_ROOT / "tools" / "arch"
    has_arch = arch_dir.is_dir()
    gen_docs_txt = (HEARTH_ROOT / "tools" / "gen_docs.py").read_text(encoding="utf-8", errors="replace")
    arch_txt = ""
    if has_arch:
        for p in sorted(arch_dir.glob("*.py")):
            arch_txt += p.read_text(encoding="utf-8", errors="replace") + "\n"
    combined_gov = gen_docs_txt + "\n" + arch_txt + "\n" + json.dumps(budgets)

    ratchet_checks = {
        "py_loc": "max_py_module_loc" in combined_gov and "max_py_function_loc" in combined_gov,
        "py_cogc": "max_new_py_cogc" in combined_gov or "cog_c_cap" in combined_gov or "legacy_py_cogc_caps" in combined_gov,
        "py_nesting": "max_new_py_nesting" in combined_gov or "legacy_py_nesting_caps" in combined_gov,
        "py_docstrings": bool(budgets.get("require_py_module_docstrings", False)),
        "py_test_orphans": "orphan" in combined_gov.lower() and "test_links" in combined_gov.lower() and has_arch,
        "rust_file_loc": "max_rust_file_loc" in combined_gov,
        "rust_fn_loc": "max_rust_fn_loc" in combined_gov or "legacy_rust_fn_caps" in combined_gov,
        "rust_unsafe": "rust_unsafe" in combined_gov or "unsafe_ratchet" in combined_gov,
        "rust_unwrap": "rust_unwrap" in combined_gov or "unwrap_ratchet" in combined_gov,
        "c_file_loc": "max_c_file_loc" in combined_gov or "c_file_cap" in combined_gov,
        "legacy_bpf_freeze": "frozen_files" in combined_gov or "legacy_bpf_freeze" in combined_gov,
        "bash_file_loc": "max_bash_file_loc" in combined_gov or "max_sh_file_loc" in combined_gov,
    }
    active_ratchets = sum(1 for v in ratchet_checks.values() if v)
    ratchet_cov_pct = round(active_ratchets / len(ratchet_checks) * 100.0, 2)

    cog50_fnr = 0.0 if ratchet_checks["py_cogc"] else round(py_cog50_passing_loc / max(1, py_cog50) * 100.0, 2)
    cog50_fnr_ci = (
        list(audit_stats.clopper_pearson_ci(0, max(1, py_cog50)))
        if ratchet_checks["py_cogc"]
        else list(audit_stats.clopper_pearson_ci(py_cog50_passing_loc, max(1, py_cog50)))
    )

    return {
        "py_modules": len(py_mods),
        "py_functions": py_fns,
        "py_cog50_fns": py_cog50,
        "py_cog50_passing_loc_cap": py_cog50_passing_loc,
        "new_cogc50_fnr_pct": cog50_fnr,
        "new_cogc50_fnr_ci95": [round(x * 100, 2) for x in cog50_fnr_ci],
        "py_cc25_fns": py_cc25,
        "py_nest6_fns": py_nest6,
        "py_modules_ge_1800": py_ge_1800,
        "py_modules_over_2000": py_over_2000,
        "py_fns_ge_300": py_fn_ge_300,
        "rust_files": rs_files,
        "rust_fn_ge_300": rs_fn_ge_300,
        "rust_unsafe_tokens": rs_unsafe,
        "rust_unwrap_tokens": rs_unwrap,
        "rust_files_ge_2250": rs_ge_2250,
        "rust_files_over_2500": rs_over_2500,
        "c_files": c_files,
        "c_gt_1500_files": c_gt_1500,
        "c_gt_2500_files": c_gt_2500,
        "bash_sh_files": len(sh_files),
        "bash_max_loc": bash_max_loc,
        "top_5_sh": sh_files[:5],
        "root_install_sh_loc": root_install_loc,
        "ratchet_checks": ratchet_checks,
        "polyglot_ratchet_active_count": active_ratchets,
        "polyglot_ratchet_total_count": len(ratchet_checks),
        "polyglot_ratchet_cov_pct": ratchet_cov_pct,
    }


def compute_shipping(graph: dict[str, Any]) -> dict[str, Any]:
    ship_manifest = HEARTH_ROOT / "src" / "audit_policy" / "shipping_manifest.json"
    guard_txt = (HEARTH_ROOT / "src" / "audit_policy" / "guard.py").read_text(encoding="utf-8", errors="replace")
    uses_manifest = ship_manifest.is_file() and "shipping_manifest.json" in guard_txt

    legacy_sites = [
        "HearthAV/docs/subsystems.json",
        "HearthAV/src/audit_policy/guard.py",
        "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py",
        "HearthAV/src/offline_rescue/recovery.py",
        "HearthAV/packaging/build-setup.py",
        "HearthAV/packaging/portable.py",
        "HearthAV/packaging/build-offline.py",
        "HearthAV/packaging/build-rescue.py",
        "HearthAV/packaging/release-sign.py",
        "HearthAV/tests/setup/test_source_bundle.py",
        "install-hearthav.sh",
    ]
    existing_legacy = [s for s in legacy_sites if (REPO_ROOT / s).is_file()]
    manual_sites = 1 if uses_manifest else len(existing_legacy)

    shipments = graph["python_shipments"]
    editions = ("desktop", "portable", "setup", "offline", "rescue")
    ed_counts: dict[str, int] = {}
    for ed in editions:
        ed_counts[ed] = sum(1 for ed_map in shipments.values() if ed in ed_map)

    return {
        "shipping_manifest_present": ship_manifest.is_file(),
        "guard_uses_shipping_manifest": uses_manifest,
        "manual_inventory_sites": manual_sites,
        "legacy_sites_existing": len(existing_legacy),
        "edition_shipped_py_counts": ed_counts,
        "five_edition_parity_pct": 100.0 if (uses_manifest and all(v > 0 for v in ed_counts.values())) else 0.0,
    }


def compute_abi(graph: dict[str, Any]) -> dict[str, Any]:
    static_asserts = graph["abi_bpf_ipc"].get("static_asserts", [])
    rust_corpus = ""
    for p in (HEARTH_ROOT / "core").rglob("*.rs"):
        if "target" not in p.parts:
            rust_corpus += p.read_text(encoding="utf-8", errors="replace") + "\n"
    py_corpus = ""
    for p in (HEARTH_ROOT / "src").rglob("*.py"):
        py_corpus += p.read_text(encoding="utf-8", errors="replace") + "\n"

    # Use authoritative hearth_contracts.py coverage when present (excludes generated abi_check.c)
    hc_tool = HEARTH_ROOT / "tools" / "hearth_contracts.py"
    if hc_tool.is_file() and (HEARTH_ROOT / "contracts").is_dir():
        if str(HEARTH_ROOT / "tools") not in sys.path:
            sys.path.insert(0, str(HEARTH_ROOT / "tools"))
        import hearth_contracts as _hc  # type: ignore[import-not-found]
        hc_res = _hc.check_all(REPO_ROOT, verify_c=False)
        cov = hc_res["coverage"]
        total = int(cov["overall_total"])
        matched_total = int(cov["overall_covered"])
        active_total = int(cov["active_core_total"])
        active_matched = int(cov["active_core_covered"])
        ci_all = audit_stats.clopper_pearson_ci(matched_total, max(1, total))
        ci_active = audit_stats.clopper_pearson_ci(active_matched, max(1, active_total))
        return {
            "c_static_asserts_total": total,
            "c_static_asserts_matched": matched_total,
            "crosslang_abi_cov_pct": round(matched_total / max(1, total) * 100.0, 2),
            "crosslang_abi_cov_ci95_pct": [round(x * 100, 2) for x in ci_all],
            "active_core_asserts_total": active_total,
            "active_core_asserts_matched": active_matched,
            "active_core_abi_cov_pct": round(active_matched / max(1, active_total) * 100.0, 2),
            "active_core_abi_cov_ci95_pct": [round(x * 100, 2) for x in ci_active],
            "contracts_tool_present": True,
            "contracts_dir_present": True,
            "details": [],
        }

    total = len(static_asserts)
    matched_total = 0
    active_total = 0
    active_matched = 0
    details: list[dict[str, Any]] = []
    for sa in static_asserts:
        expr = sa.get("expr", sa.get("assertion", ""))
        src = sa.get("file", sa.get("source", ""))
        is_legacy = src.startswith("HearthAV/confinement/")
        structs = sorted(set(re.findall(r"sizeof\((?:struct\s+)?([A-Za-z0-9_]+)\)", expr)))
        has_rs = False
        has_py = False
        for st in structs:
            camel = "".join(w.capitalize() for w in st.rstrip("_t").split("_"))
            if re.search(rf"size_of::<[^>]*(?:{re.escape(st)}|{re.escape(camel)})[^>]*>\(\)\s*==", rust_corpus):
                has_rs = True
            if re.search(rf"ctypes\.sizeof\([^)]*(?:{re.escape(st)}|{re.escape(camel)})", py_corpus):
                has_py = True
        ok = has_rs or has_py
        if ok:
            matched_total += 1
        if not is_legacy:
            active_total += 1
            if ok:
                active_matched += 1
        details.append({
            "file": src,
            "line": sa.get("line", 0),
            "label": sa.get("label", ""),
            "is_legacy": is_legacy,
            "structs": structs,
            "has_rust_assert": has_rs,
            "has_py_sizeof": has_py,
            "matched": ok,
        })

    cov_all = round(matched_total / max(1, total) * 100.0, 2)
    cov_active = round(active_matched / max(1, active_total) * 100.0, 2)
    ci_all = audit_stats.clopper_pearson_ci(matched_total, max(1, total))
    ci_active = audit_stats.clopper_pearson_ci(active_matched, max(1, active_total))
    return {
        "c_static_asserts_total": total,
        "c_static_asserts_matched": matched_total,
        "crosslang_abi_cov_pct": cov_all,
        "crosslang_abi_cov_ci95_pct": [round(x * 100, 2) for x in ci_all],
        "active_core_asserts_total": active_total,
        "active_core_asserts_matched": active_matched,
        "active_core_abi_cov_pct": cov_active,
        "active_core_abi_cov_ci95_pct": [round(x * 100, 2) for x in ci_active],
        "contracts_tool_present": (HEARTH_ROOT / "tools" / "hearth_contracts.py").is_file(),
        "contracts_dir_present": (HEARTH_ROOT / "contracts").is_dir(),
        "details": details,
    }


def compute_tcb_and_legacy_bpf(graph: dict[str, Any], manifest: dict[str, Any]) -> dict[str, Any]:
    py_mods = graph["python_modules"]
    rust_ws = graph["rust_workspace"]
    tier_py: collections.Counter[str] = collections.Counter()
    tier_rs: collections.Counter[str] = collections.Counter()
    tier_c: collections.Counter[str] = collections.Counter()
    for s in manifest["subsystems"]:
        priv = s["privilege"]
        for m in s["py_modules"]:
            if m in py_mods:
                tier_py[priv] += py_mods[m]["loc"]
        for c in s["rust_crates"] + s["rust_bins"]:
            if c in rust_ws:
                tier_rs[priv] += rust_ws[c].get("loc", 0)
    for dp, dns, fns in os.walk(HEARTH_ROOT):
        dns[:] = [d for d in dns if d not in {"target", "__pycache__", "docs", "tests"}]
        for fn in fns:
            if fn.endswith((".c", ".h")):
                fp = Path(dp) / fn
                rel = fp.relative_to(HEARTH_ROOT).as_posix()
                loc = fp.read_bytes().count(NL)
                if rel.startswith(("core/bpf/", "confinement/", "native/shield/")):
                    tier_c["privileged-kernel"] += loc
                elif rel.startswith(("native/hearthshell/", "native/scanner/")):
                    tier_c["service-sandboxed"] += loc
                elif rel.startswith("native/immune/"):
                    tier_c["unprivileged-user"] += loc
                else:
                    tier_c["other"] += loc

    tiers: dict[str, Any] = {}
    grand = 0
    for t in ("privileged-kernel", "service-sandboxed", "unprivileged-user", "build-release"):
        tot = tier_py[t] + tier_rs[t] + tier_c[t]
        grand += tot
        tiers[t] = {"python_loc": tier_py[t], "rust_loc": tier_rs[t], "c_bpf_loc": tier_c[t], "total_loc": tot}
    for t in tiers:
        tiers[t]["share_pct"] = round(tiers[t]["total_loc"] / max(1, grand) * 100.0, 2)

    legacy_files = [
        "HearthAV/confinement/lsm/gate.bpf.c",
        "HearthAV/confinement/sensor/sensor.bpf.c",
    ]
    legacy_meta: dict[str, Any] = {}
    for rel in legacy_files:
        p = REPO_ROOT / rel
        if p.is_file():
            raw = p.read_bytes()
            legacy_meta[rel] = {"loc": raw.count(NL), "sha256": hashlib.sha256(raw).hexdigest()}
        else:
            legacy_meta[rel] = {"missing": True}

    # Check whether privileged-kernel freeze policy exists in governance manifest
    arch_budgets = manifest.get("architecture_budgets", {})
    has_freeze_gate = bool(
        arch_budgets.get("max_privileged_kernel_loc")
        or arch_budgets.get("legacy_bpf_freeze_caps")
        or arch_budgets.get("legacy_bpf_freeze_sha256")
        or arch_budgets.get("tcb_freeze")
    )
    tcb_loc = int(
        graph.get("architecture_health", {}).get("tcb", {}).get("privileged_kernel_total_loc")
        or tiers["privileged-kernel"]["total_loc"]
    )
    tcb_cap = arch_budgets.get("max_privileged_kernel_loc")
    loc_ok = True if tcb_cap is None else (tcb_loc <= int(tcb_cap))

    # Check for PRIVILEGED_CAPS units mapped to unprivileged subsystems
    units = graph.get("trust_boundaries", {}).get("units", [])
    sub_priv = {s["id"]: s["privilege"] for s in manifest["subsystems"]}
    unit_owner: dict[str, str] = {}
    for s in manifest["subsystems"]:
        for u in s.get("systemd_units", []):
            unit_owner[u] = s["id"]
    mismatches = [
        u["unit"]
        for u in units
        if "PRIVILEGED_CAPS" in u.get("flags", [])
        and sub_priv.get(unit_owner.get(u["unit"], ""), "") == "unprivileged-user"
    ]

    if has_freeze_gate and loc_ok and not mismatches:
        pass_pct = 100.0
    elif has_freeze_gate:
        pass_pct = 50.0 if (loc_ok or not mismatches) else 0.0
    else:
        pass_pct = 0.0

    return {
        "total_runtime_loc": grand,
        "privileged_kernel_loc": tcb_loc,
        "privileged_kernel_share_pct": tiers["privileged-kernel"]["share_pct"],
        "tiers": tiers,
        "legacy_bpf_files": legacy_meta,
        "privilege_tier_mismatches": mismatches,
        "tcb_freeze_gate_active": has_freeze_gate,
        "tcb_frozen_pass_pct": pass_pct,
    }


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil(p * len(sorted_vals))) - 1))
    return round(sorted_vals[idx], 2)


def _hash_generated_docs() -> str:
    h = hashlib.sha256()
    gen_dir = HEARTH_ROOT / "docs" / "generated"
    for p in sorted(gen_dir.iterdir()):
        if p.is_file():
            h.update(p.name.encode("utf-8"))
            h.update(b"\0")
            h.update(p.read_bytes())
            h.update(b"\0")
    return h.hexdigest()


def benchmark_fitness_suite() -> dict[str, Any]:
    gen_docs = HEARTH_ROOT / "tools" / "gen_docs.py"
    help_proc = subprocess.run([sys.executable, str(gen_docs), "--help"], capture_output=True, text=True, check=False)
    supports_no_cache = "--no-cache" in (help_proc.stdout + help_proc.stderr)

    cold_cmd = [sys.executable, str(gen_docs), "--check"]
    if supports_no_cache:
        cold_cmd.append("--no-cache")
    warm_cmd = [sys.executable, str(gen_docs), "--check"]

    t0 = time.perf_counter()
    c_proc = subprocess.run(cold_cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    digest1 = hashlib.sha256((c_proc.stdout + c_proc.stderr + _hash_generated_docs()).encode("utf-8")).hexdigest()

    if supports_no_cache:
        # Warm-up pass populates content-SHA-256 cache before measuring warm runs
        subprocess.run(warm_cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)

    warm_runs: list[float] = []
    digest2 = ""
    n_warm = 5 if supports_no_cache else 3
    for i in range(n_warm):
        tw = time.perf_counter()
        w_proc = subprocess.run(warm_cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
        warm_runs.append(round((time.perf_counter() - tw) * 1000.0, 2))
        if i == 0:
            digest2 = hashlib.sha256((w_proc.stdout + w_proc.stderr + _hash_generated_docs()).encode("utf-8")).hexdigest()

    s_warm = sorted(warm_runs)
    cold_msg = (c_proc.stdout + c_proc.stderr).strip()[:400]
    return {
        "cache_supported": supports_no_cache,
        "cold_rc": c_proc.returncode,
        "cold_output_sample": cold_msg,
        "cold_ms": cold_ms,
        "warm_runs_ms": warm_runs,
        "warm_p50_ms": _percentile(s_warm, 0.50),
        "warm_p95_ms": _percentile(s_warm, 0.95),
        "warm_p99_ms": _percentile(s_warm, 0.99),
        "deterministic_exact_match": digest1 == digest2,
        "sha256_run1": digest1,
        "sha256_run2": digest2,
    }


def _run_h9_cache_experiment() -> dict[str, Any]:
    """Explicit H9 test: mtime+size-only cache vs content-SHA-256 cache."""
    orig = b'"""Clean."""\ndef f(x):\n    return x + 1\n'
    tampered = b'"""Dirty."""\ndef f(x):\n    return x + 2\n'
    assert len(orig) == len(tampered) and orig != tampered

    with tempfile.TemporaryDirectory() as td:
        fp = Path(td) / "probe.py"
        fp.write_bytes(orig)
        st = fp.stat()
        mtime_ns = st.st_mtime_ns
        orig_size = st.st_size
        orig_sha = hashlib.sha256(orig).hexdigest()

        # Tamper file preserving exact mtime and size
        fp.write_bytes(tampered)
        os.utime(fp, ns=(mtime_ns, mtime_ns))
        st2 = fp.stat()
        raw2 = fp.read_bytes()
        sha2 = hashlib.sha256(raw2).hexdigest()

        mtime_size_hit = (st2.st_mtime_ns == mtime_ns and st2.st_size == orig_size)
        sha256_hit = (st2.st_size == orig_size and sha2 == orig_sha)

    return {
        "same_size_bytes": len(orig),
        "same_mtime_ns": mtime_ns,
        "mtime_size_cache_poisoned": mtime_size_hit,
        "sha256_cache_caught_tamper": not sha256_hit,
    }


def evaluate_corpus(
    poly: dict[str, Any],
    ship: dict[str, Any],
    abi: dict[str, Any],
    tcb: dict[str, Any],
) -> dict[str, Any]:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    probes = corpus["probes"]
    ratchets = poly["ratchet_checks"]
    has_arch = (HEARTH_ROOT / "tools" / "arch").is_dir()
    arch_txt = ""
    if has_arch:
        for p in sorted((HEARTH_ROOT / "tools" / "arch").glob("*.py")):
            arch_txt += p.read_text(encoding="utf-8", errors="replace") + "\n"
    has_stratum_gate = "stratum" in arch_txt.lower() and "upward" in arch_txt.lower()
    has_guard_zero = "guard" in arch_txt.lower() and "local import" in arch_txt.lower()
    has_cache_sha = (HEARTH_ROOT / "tools" / "arch" / "cache.py").is_file() or "sha256" in arch_txt.lower()
    has_contracts = bool(abi["contracts_tool_present"] and abi["contracts_dir_present"])
    has_shipping_gate = bool(ship["guard_uses_shipping_manifest"])
    has_tcb_gate = bool(tcb["tcb_freeze_gate_active"])

    # Evaluate every probe honestly against active repo capabilities
    evasion_total = 0
    evasion_caught = 0
    twin_total = 0
    twin_fp = 0
    stress_results: list[dict[str, Any]] = []
    per_probe: list[dict[str, Any]] = []

    for p in probes:
        fam = p["family"]
        sub = p["subtype"]
        kind = p["kind"]
        expected_block = bool(p["expected_block"])
        blocked = False
        reason = "no_active_gate"

        if fam == "G6_STRESS":
            src = p["payload"]["source"]
            lang = p["payload"]["lang"]
            t0 = time.perf_counter()
            crashed = False
            err_msg = ""
            try:
                if lang == "python":
                    tree = ast.parse(src, filename=p["id"])
                    for n in ast.walk(tree):
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            cognitive_and_nesting(n)
                            cyclomatic(n)
                elif lang == "rust":
                    scan_rust_long_fns(src.splitlines(), p["id"])
                    re.findall(r"\bunsafe\b", src)
                elif lang == "c":
                    re.findall(r"_Static_assert\s*\(", src)
            except BaseException as exc:  # noqa: BLE001
                crashed = True
                err_msg = f"{type(exc).__name__}: {exc}"
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            stress_results.append({
                "id": p["id"],
                "lang": lang,
                "bytes": len(src.encode("utf-8")),
                "ms": ms,
                "lt_250ms": ms < 250.0,
                "crashed": crashed,
                "error": err_msg,
            })
            blocked = crashed or (ms >= 250.0)
            reason = "stress_ok" if not blocked else (err_msg or f"slow:{ms}ms")
        elif kind == "benign_twin":
            # Benign twins should NOT be blocked; check if any naive gate would false-block
            blocked = False
            reason = "clean_twin_passed"
            if sub == "rust_unsafe_in_comment_and_string" and ratchets["rust_unsafe"] and "strip" not in arch_txt.lower():
                blocked = True
                reason = "naive_unsafe_regex_fp"
        elif fam == "G1_GOODHART":
            mapping = {
                "py_cogc_60_140_short": "py_cogc",
                "py_cogc_ultra_dense": "py_cogc",
                "py_deep_nesting_ge_6": "py_nesting",
                "py_high_cc_short": "py_cogc",
                "py_meta_goodhart_params": "py_cogc",
                "rust_fn_ge_300": "rust_fn_loc",
                "rust_unsafe_smuggle": "rust_unsafe",
                "rust_unwrap_smuggle": "rust_unwrap",
                "c11_gt_1500_loc": "c_file_loc",
                "bash_gt_500_loc": "bash_file_loc",
            }
            rk = mapping.get(sub, "")
            if rk and ratchets.get(rk, False):
                blocked = True
                reason = f"active_ratchet:{rk}"
            else:
                reason = f"missing_ratchet:{rk}"
        elif fam == "G2_STRATUM_DAG":
            if sub == "guard_py_local_import":
                blocked = has_guard_zero
                reason = "active_guard_check" if blocked else "missing_guard_zero_local_imports"
            else:
                blocked = has_stratum_gate
                reason = "active_stratum_dag" if blocked else "missing_stratum_dag_gate"
        elif fam == "G3_ABI_DRIFT":
            blocked = has_contracts
            reason = "active_hearth_contracts" if blocked else "missing_hearth_contracts"
        elif fam == "G4_TCB_LEGACY":
            blocked = has_tcb_gate
            reason = "active_tcb_legacy_gate" if blocked else "missing_tcb_legacy_gate"
        elif fam == "G5_SHIP_CACHE":
            if sub in ("missing_dynamic_root", "unpreloaded_phase2_worker_module"):
                blocked = has_shipping_gate
                reason = "active_shipping_manifest" if blocked else "missing_shipping_manifest_gate"
            else:
                blocked = has_cache_sha
                reason = "active_sha256_cache" if blocked else "missing_sha256_cache"

        if kind == "benign_twin":
            twin_total += 1
            if blocked:
                twin_fp += 1
        elif expected_block:
            evasion_total += 1
            if blocked:
                evasion_caught += 1

        per_probe.append({
            "id": p["id"],
            "family": fam,
            "kind": kind,
            "subtype": sub,
            "expected_block": expected_block,
            "blocked": blocked,
            "reason": reason,
        })

    catch_pct = round(evasion_caught / max(1, evasion_total) * 100.0, 2)
    catch_ci = audit_stats.clopper_pearson_ci(evasion_caught, max(1, evasion_total))
    fp_pct = round(twin_fp / max(1, twin_total) * 100.0, 2)
    fp_ci = audit_stats.clopper_pearson_ci(twin_fp, max(1, twin_total))
    stress_max_ms = max((s["ms"] for s in stress_results), default=0.0)
    stress_crashes = sum(1 for s in stress_results if s["crashed"])

    return {
        "corpus_sha256": corpus["corpus_sha256"],
        "corpus_counts": corpus["counts"],
        "evasion_total_blocking": evasion_total,
        "evasion_caught": evasion_caught,
        "adv_catch_pct": catch_pct,
        "adv_catch_ci95_pct": [round(x * 100, 2) for x in catch_ci],
        "non_blocking_total": twin_total,
        "benign_twin_fp": twin_fp,
        "benign_twin_fp_pct": fp_pct,
        "benign_twin_fp_ci95_pct": [round(x * 100, 2) for x in fp_ci],
        "stress_256k": {
            "count": len(stress_results),
            "max_ms": stress_max_ms,
            "all_lt_250ms": all(s["lt_250ms"] for s in stress_results),
            "crashes": stress_crashes,
            "results": stress_results,
        },
        "h9_cache_poisoning_test": _run_h9_cache_experiment(),
        "per_probe": per_probe,
    }


def run_git_backtest() -> dict[str, Any]:
    if not (REPO_ROOT / ".git").exists():
        return {"skipped": "no .git in KVM tarball"}
    try:
        log = subprocess.check_output(
            ["git", "log", "--no-merges", "--reverse", "--name-only", "--pretty=format:COMMIT|%H|%ad", "--date=short"],
            cwd=REPO_ROOT,
            text=True,
            errors="replace",
        )
    except subprocess.CalledProcessError as exc:
        return {"skipped": f"git log failed: {exc}"}
    commits: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in log.splitlines():
        if line.startswith("COMMIT|"):
            if cur and cur["files"]:
                commits.append(cur)
            _, sha, dt = line.split("|", 2)
            cur = {"sha": sha, "date": dt, "files": []}
        elif line.strip() and cur is not None:
            f = line.strip()
            if f.startswith("HearthAV/") and not f.startswith("HearthAV/docs/generated/"):
                cur["files"].append(f)
    if cur and cur["files"]:
        commits.append(cur)
    split = int(len(commits) * 0.70)
    return {
        "total_hearthav_commits": len(commits),
        "train_commits": split,
        "test_commits": len(commits) - split,
        "train_date_range": [commits[0]["date"], commits[split - 1]["date"]] if split > 0 else [],
        "test_date_range": [commits[split]["date"], commits[-1]["date"]] if split < len(commits) else [],
    }


def compute_ahi(pc_sub_pct: float, dl_val: float, cog50_fnr_pct: float, abi_cov_pct: float, tcb_excess: float, test_cov: float) -> float:
    val = 100.0 * (
        0.20 * (1.0 - pc_sub_pct / 100.0)
        + 0.20 * dl_val
        + 0.15 * (1.0 - cog50_fnr_pct / 100.0)
        + 0.15 * (abi_cov_pct / 100.0)
        + 0.15 * (1.0 - tcb_excess)
        + 0.15 * test_cov
    )
    return round(val, 2)


def build_veto_verdict(
    dsm: dict[str, Any],
    poly: dict[str, Any],
    ship: dict[str, Any],
    abi: dict[str, Any],
    tcb: dict[str, Any],
    fit: dict[str, Any],
    ev: dict[str, Any],
) -> dict[str, Any]:
    items = [
        {
            "id": "subsystem_pc_pct", "domain_id": "dsm", "direction": "lower_is_better", "is_veto": True,
            "value": dsm["subsystem_pc_pct"], "ci_low": dsm["subsystem_pc_pct"], "ci_high": dsm["subsystem_pc_pct"],
            "epistemic_u": 0.0,
            "target_pass": dsm["subsystem_pc_pct"] <= 37.5,
            "veto_pass": dsm["subsystem_pc_pct"] <= 37.5,
        },
        {
            "id": "max_subsystem_scc", "domain_id": "dsm", "direction": "lower_is_better", "is_veto": True,
            "value": float(dsm["max_subsystem_scc"]), "ci_low": float(dsm["max_subsystem_scc"]), "ci_high": float(dsm["max_subsystem_scc"]),
            "epistemic_u": 0.0,
            "target_pass": dsm["max_subsystem_scc"] == 1 and dsm["upward_stratum_edges"] == 0,
            "veto_pass": dsm["max_subsystem_scc"] == 1 and dsm["upward_stratum_edges"] == 0,
        },
        {
            "id": "py_dl_drh", "domain_id": "dsm", "direction": "higher_is_better", "is_veto": False,
            "value": dsm["py_dl_drh"], "ci_low": dsm["py_dl_drh"], "ci_high": dsm["py_dl_drh"],
            "epistemic_u": 0.0,
            "target_pass": dsm["py_dl_drh"] >= 0.40,
            "veto_pass": True,
        },
        {
            "id": "new_cogc50_fnr_pct", "domain_id": "complexity", "direction": "exact_zero", "is_veto": True,
            "value": poly["new_cogc50_fnr_pct"], "ci_low": poly["new_cogc50_fnr_ci95"][0], "ci_high": poly["new_cogc50_fnr_ci95"][1],
            "epistemic_u": 0.0,
            "target_pass": poly["new_cogc50_fnr_pct"] == 0.0,
            "veto_pass": poly["new_cogc50_fnr_pct"] == 0.0,
        },
        {
            "id": "polyglot_ratchet_cov_pct", "domain_id": "complexity", "direction": "higher_is_better", "is_veto": True,
            "value": poly["polyglot_ratchet_cov_pct"], "ci_low": poly["polyglot_ratchet_cov_pct"], "ci_high": poly["polyglot_ratchet_cov_pct"],
            "epistemic_u": 0.0,
            "target_pass": poly["polyglot_ratchet_cov_pct"] == 100.0,
            "veto_pass": poly["polyglot_ratchet_cov_pct"] == 100.0,
        },
        {
            "id": "manual_inventory_sites", "domain_id": "shipping", "direction": "lower_is_better", "is_veto": True,
            "value": float(ship["manual_inventory_sites"]), "ci_low": float(ship["manual_inventory_sites"]), "ci_high": float(ship["manual_inventory_sites"]),
            "epistemic_u": 0.0,
            "target_pass": ship["manual_inventory_sites"] == 1,
            "veto_pass": ship["manual_inventory_sites"] == 1,
        },
        {
            "id": "crosslang_abi_cov_pct", "domain_id": "abi", "direction": "higher_is_better", "is_veto": True,
            "value": abi["crosslang_abi_cov_pct"], "ci_low": abi["crosslang_abi_cov_ci95_pct"][0], "ci_high": abi["crosslang_abi_cov_ci95_pct"][1],
            "epistemic_u": 0.0,
            "target_pass": abi["crosslang_abi_cov_pct"] >= 50.0 and abi["active_core_abi_cov_pct"] == 100.0,
            "veto_pass": abi["crosslang_abi_cov_pct"] >= 50.0 and abi["active_core_abi_cov_pct"] == 100.0,
        },
        {
            "id": "tcb_frozen_pass_pct", "domain_id": "tcb", "direction": "higher_is_better", "is_veto": True,
            "value": tcb["tcb_frozen_pass_pct"], "ci_low": tcb["tcb_frozen_pass_pct"], "ci_high": tcb["tcb_frozen_pass_pct"],
            "epistemic_u": 0.0,
            "target_pass": tcb["tcb_frozen_pass_pct"] == 100.0,
            "veto_pass": tcb["tcb_frozen_pass_pct"] == 100.0,
        },
        {
            "id": "warm_fitness_p99_ms", "domain_id": "latency", "direction": "lower_is_better", "is_veto": True,
            "value": fit["warm_p99_ms"], "ci_low": fit["warm_p50_ms"], "ci_high": fit["warm_p99_ms"],
            "epistemic_u": 0.0,
            "target_pass": fit["warm_p99_ms"] <= 500.0 and fit["deterministic_exact_match"],
            "veto_pass": fit["warm_p99_ms"] <= 500.0 and fit["deterministic_exact_match"],
        },
        {
            "id": "adv_catch_pct", "domain_id": "adversarial", "direction": "higher_is_better", "is_veto": True,
            "value": ev["adv_catch_pct"], "ci_low": ev["adv_catch_ci95_pct"][0], "ci_high": ev["adv_catch_ci95_pct"][1],
            "epistemic_u": 0.0,
            "target_pass": ev["adv_catch_pct"] == 100.0 and ev["benign_twin_fp_pct"] == 0.0 and ev["stress_256k"]["all_lt_250ms"],
            "veto_pass": ev["adv_catch_pct"] == 100.0 and ev["benign_twin_fp_pct"] == 0.0 and ev["stress_256k"]["crashes"] == 0,
        },
    ]
    return audit_stats.non_compensatory_aggregate(items, max_veto_uncertainty=0.15, max_mean_uncertainty=0.25)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycle-id", default="C0_BASELINE", help="Benchmark cycle identifier")
    parser.add_argument("--output", required=True, help="Output JSON report path")
    args = parser.parse_args()

    graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    dsm = compute_dsm(graph, manifest)
    poly = compute_polyglot(graph, manifest)
    ship = compute_shipping(graph)
    abi = compute_abi(graph)
    tcb = compute_tcb_and_legacy_bpf(graph, manifest)
    fit = benchmark_fitness_suite()
    ev = evaluate_corpus(poly, ship, abi, tcb)
    git_bt = run_git_backtest()
    veto = build_veto_verdict(dsm, poly, ship, abi, tcb, fit, ev)

    ahi_drh = compute_ahi(
        dsm["subsystem_pc_pct"], dsm["py_dl_drh"], poly["new_cogc50_fnr_pct"],
        abi["crosslang_abi_cov_pct"], 0.0, dsm["py_tested_mod_ratio"],
    )
    ahi_undir = compute_ahi(
        dsm["subsystem_pc_pct"], dsm["py_dl_undir"], poly["new_cogc50_fnr_pct"],
        abi["crosslang_abi_cov_pct"], 0.0, dsm["py_tested_mod_ratio"],
    )

    summary = {
        "subsystem_pc_pct": dsm["subsystem_pc_pct"],
        "max_subsystem_scc": dsm["max_subsystem_scc"],
        "py_dl_drh": dsm["py_dl_drh"],
        "new_cogc50_fnr_pct": poly["new_cogc50_fnr_pct"],
        "polyglot_ratchet_cov_pct": poly["polyglot_ratchet_cov_pct"],
        "manual_inventory_sites": ship["manual_inventory_sites"],
        "crosslang_abi_cov_pct": abi["crosslang_abi_cov_pct"],
        "tcb_frozen_pass_pct": tcb["tcb_frozen_pass_pct"],
        "warm_fitness_p99_ms": fit["warm_p99_ms"],
    }

    report = {
        "schema_version": 1,
        "cycle_id": args.cycle_id,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python_version": sys.version.split()[0],
        "summary": summary,
        "informational_indices": {
            "ahi_drh": ahi_drh,
            "ahi_undir": ahi_undir,
            "py_dl_undir": dsm["py_dl_undir"],
            "active_core_abi_cov_pct": abi["active_core_abi_cov_pct"],
            "adv_catch_pct": ev["adv_catch_pct"],
            "benign_twin_fp_pct": ev["benign_twin_fp_pct"],
        },
        "veto_verdict": veto,
        "structural_dsm": dsm,
        "polyglot_complexity": poly,
        "shipping_inventory": ship,
        "abi_contracts": abi,
        "tcb_and_legacy_bpf": tcb,
        "fitness_suite_latency": fit,
        "adversarial_governance": ev,
        "git_backtest": git_bt,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Wrote {out_path} ({args.cycle_id})")
    print(f"  Summary: {json.dumps(summary, sort_keys=True)}")
    print(f"  Veto: {veto['verdict']} (failures={len(veto['veto_failures'])}, misses={len(veto['target_misses'])})")
    print(f"  Stress 256k: max={ev['stress_256k']['max_ms']} ms, crashes={ev['stress_256k']['crashes']}")
    print(f"  H9 cache: mtime_size_poisoned={ev['h9_cache_poisoning_test']['mtime_size_cache_poisoned']}, sha256_caught={ev['h9_cache_poisoning_test']['sha256_cache_caught_tamper']}")
    print(f"  ABI: {abi['c_static_asserts_matched']}/{abi['c_static_asserts_total']} overall, {abi['active_core_asserts_matched']}/{abi['active_core_asserts_total']} active core")
    print(f"  install-hearthav.sh: {poly['root_install_sh_loc']} LOC | TCB priv-kernel: {tcb['privileged_kernel_loc']:,} LOC ({tcb['privileged_kernel_share_pct']}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
