#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 2: Cognitive Complexity, Goodhart's Law on LOC Ratchets & Polyglot Blind Spots.

Read-only static analysis of:
  - All 173 Python runtime modules (exact Campbell 2018 Cognitive Complexity with elif
    handling, McCabe Cyclomatic Complexity, Max Nesting Depth, LOC ceiling-hugging)
  - All 221 Rust .rs files in HearthAV/core/ (LOC, fn LOC >= 200/300, unsafe, unwrap)
  - All 66 C11/eBPF .c/.h files in HearthAV/
  - Root install-hearthav.sh and HearthAV/tools/*.py
"""
from __future__ import annotations

import ast
import collections
import json
import math
import os
import re
from pathlib import Path

NL = b"\n"
REPO_ROOT = Path(__file__).resolve().parents[4]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
GRAPH_PATH = HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json"
MANIFEST_PATH = HEARTH_ROOT / "docs" / "subsystems.json"
OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp2_results.json"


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
                score += 1  # hybrid: +1, no nesting penalty
                visit_expr(elif_node.test, depth)
                visit_stmts(elif_node.body, depth + 1)
                orelse = elif_node.orelse
            if orelse:
                score += 1  # else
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


def pearson_r(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((a - mx) * (b - my) for a, b in zip(xs, ys))
    dx = math.sqrt(sum((a - mx) ** 2 for a in xs))
    dy = math.sqrt(sum((b - my) ** 2 for b in ys))
    if dx == 0 or dy == 0:
        return 0.0
    return num / (dx * dy)


def rankdata(vals: list[float]) -> list[float]:
    n = len(vals)
    order = sorted(range(n), key=lambda i: vals[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and vals[order[j + 1]] == vals[order[i]]:
            j += 1
        avg_r = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg_r
        i = j + 1
    return ranks


def spearman_rho(xs: list[float], ys: list[float]) -> float:
    return pearson_r(rankdata(xs), rankdata(ys))


def analyze_python_file(path: Path, rel: str) -> tuple[dict, list[dict]]:
    src = path.read_text(encoding="utf-8", errors="replace")
    loc = path.read_bytes().count(NL)
    tree = ast.parse(src, filename=rel)
    mod_cc = 0
    mod_cog = 0
    mod_max_nest = 0
    mod_fns = 0
    globals_mut = 0
    dyn_reflect = 0
    for n in ast.walk(tree):
        if isinstance(n, ast.Global):
            globals_mut += len(n.names)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"getattr", "setattr", "delattr", "__import__"}:
            dyn_reflect += 1
    fn_rows = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = getattr(n, "end_lineno", n.lineno) - n.lineno + 1
            cc = cyclomatic(n)
            cog, nest = cognitive_and_nesting(n)
            mod_cc += cc
            mod_cog += cog
            mod_max_nest = max(mod_max_nest, nest)
            mod_fns += 1
            fn_rows.append({
                "module": Path(rel).stem,
                "rel": rel,
                "function": n.name,
                "line": n.lineno,
                "loc": span,
                "cc": cc,
                "cog_c": cog,
                "max_nesting": nest,
            })
    mod_row = {
        "module": Path(rel).stem,
        "rel": rel,
        "loc": loc,
        "functions": mod_fns,
        "total_cc": mod_cc,
        "total_cog_c": mod_cog,
        "max_nesting": mod_max_nest,
        "globals_declared": globals_mut,
        "dynamic_reflect_calls": dyn_reflect,
    }
    return mod_row, fn_rows


def scan_rust_long_fns(lines: list[str], rel: str) -> list[dict]:
    out = []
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


def main() -> None:
    graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    budgets = manifest["size_budgets"]
    py_mods = graph["python_modules"]

    # 1. Python runtime analysis
    mod_rows = []
    fn_rows = []
    loc_hist = collections.Counter()
    for mod, info in sorted(py_mods.items()):
        p = HEARTH_ROOT / info["rel"]
        mrow, frows = analyze_python_file(p, info["rel"])
        mod_rows.append(mrow)
        fn_rows.extend(frows)
        b = (mrow["loc"] // 200) * 200
        loc_hist[f"{b:04d}-{b + 199:04d}"] += 1

    fn_rows.sort(key=lambda r: (-r["cog_c"], -r["cc"], r["rel"], r["line"]))
    mod_rows.sort(key=lambda r: (-r["total_cog_c"], -r["total_cc"], r["rel"]))

    max_mod_cap = budgets["max_py_module_loc"]
    max_fn_cap = budgets["max_py_function_loc"]
    legacy_fn_caps = budgets.get("legacy_py_function_caps", {})

    fn_locs = [float(r["loc"]) for r in fn_rows]
    fn_cogs = [float(r["cog_c"]) for r in fn_rows]
    fn_ccs = [float(r["cc"]) for r in fn_rows]

    cog_gt_15 = [r for r in fn_rows if r["cog_c"] > 15]
    cog_gt_25 = [r for r in fn_rows if r["cog_c"] > 25]
    cog_gt_50 = [r for r in fn_rows if r["cog_c"] > 50]
    cog_gt_100 = [r for r in fn_rows if r["cog_c"] > 100]
    cc_gt_15 = [r for r in fn_rows if r["cc"] > 15]
    cc_gt_25 = [r for r in fn_rows if r["cc"] > 25]

    cog50_passing_loc = [r for r in cog_gt_50 if r["loc"] < max_fn_cap]
    cog25_passing_loc = [r for r in cog_gt_25 if r["loc"] < max_fn_cap]
    cc25_passing_loc = [r for r in cc_gt_25 if r["loc"] < max_fn_cap]

    # Ceiling hugging
    mods_ge_1800 = [r for r in mod_rows if r["loc"] >= 1800]
    mods_ge_1900 = [r for r in mod_rows if r["loc"] >= 1900]
    mods_over_cap = [r for r in mod_rows if r["loc"] > max_mod_cap]
    fns_250_299 = [r for r in fn_rows if 250 <= r["loc"] < 300]
    fns_ge_300 = [r for r in fn_rows if r["loc"] >= 300]

    # 2. Rust workspace analysis
    rs_files = []
    rs_long_fns = []
    total_unsafe = 0
    files_with_unsafe = 0
    files_forbid_unsafe = 0
    total_unwrap = 0
    total_rs_fns = 0
    for dp, dns, fns in os.walk(HEARTH_ROOT / "core"):
        dns[:] = [d for d in dns if d not in {"target"}]
        for fn in fns:
            if not fn.endswith(".rs"):
                continue
            p = Path(dp) / fn
            rel = p.relative_to(HEARTH_ROOT).as_posix()
            raw = p.read_bytes()
            txt = raw.decode("utf-8", errors="replace")
            loc = raw.count(NL)
            unsafe_cnt = len(re.findall(r"\bunsafe\b", txt))
            forbid = "forbid(unsafe_code)" in txt
            unwrap_cnt = len(re.findall(r"\.unwrap\(", txt))
            fn_cnt = len(re.findall(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?fn\s+", txt, re.M))
            total_unsafe += unsafe_cnt
            if unsafe_cnt > 0:
                files_with_unsafe += 1
            if forbid:
                files_forbid_unsafe += 1
            total_unwrap += unwrap_cnt
            total_rs_fns += fn_cnt
            rs_files.append({
                "file": rel,
                "loc": loc,
                "unsafe_tokens": unsafe_cnt,
                "unwrap_calls": unwrap_cnt,
                "forbid_unsafe": forbid,
                "fn_count": fn_cnt,
            })
            rs_long_fns.extend(scan_rust_long_fns(txt.splitlines(), rel))
    rs_files.sort(key=lambda r: (-r["loc"], r["file"]))
    rs_long_fns.sort(key=lambda r: (-r["loc"], r["file"]))
    rs_ge_2000 = [r for r in rs_files if r["loc"] >= 2000]
    rs_ge_2250 = [r for r in rs_files if r["loc"] >= 2250]
    rs_over_2500 = [r for r in rs_files if r["loc"] > budgets["max_rust_file_loc"]]

    # 3. C11 & eBPF surface
    c_files = []
    for dp, dns, fns in os.walk(HEARTH_ROOT):
        dns[:] = [d for d in dns if d not in {"target", "__pycache__", "docs"}]
        for fn in fns:
            if fn.endswith((".c", ".h")):
                p = Path(dp) / fn
                rel = p.relative_to(HEARTH_ROOT).as_posix()
                raw = p.read_bytes()
                txt = raw.decode("utf-8", errors="replace")
                is_bpf = ".bpf.c" in fn or "/bpf/" in rel
                sec_cnt = len(re.findall(r"\bSEC\(", txt))
                c_files.append({"file": rel, "loc": raw.count(NL), "is_bpf": is_bpf, "sec_hooks": sec_cnt})
    c_files.sort(key=lambda r: (-r["loc"], r["file"]))

    # 4. Governance & installer script complexity
    gov_files = []
    for f in sorted((HEARTH_ROOT / "tools").glob("*.py")) + [HEARTH_ROOT / "packaging" / "check-source.py"]:
        if f.exists():
            mrow, frows = analyze_python_file(f, f.relative_to(REPO_ROOT).as_posix())
            top_fn = max(frows, key=lambda x: x["cog_c"]) if frows else None
            gov_files.append({
                "file": mrow["rel"],
                "loc": mrow["loc"],
                "functions": mrow["functions"],
                "total_cog_c": mrow["total_cog_c"],
                "total_cc": mrow["total_cc"],
                "max_fn_cog_c": top_fn["cog_c"] if top_fn else 0,
                "max_fn_name": top_fn["function"] if top_fn else "",
            })

    install_sh = REPO_ROOT / "install-hearthav.sh"
    install_sh_loc = install_sh.read_bytes().count(NL) if install_sh.exists() else 0
    hearth_sh_files = []
    for dp, dns, fns in os.walk(HEARTH_ROOT):
        dns[:] = [d for d in dns if d not in {"target", "__pycache__", "docs"}]
        for fn in fns:
            if fn.endswith(".sh"):
                p = Path(dp) / fn
                hearth_sh_files.append({"file": p.relative_to(HEARTH_ROOT).as_posix(), "loc": p.read_bytes().count(NL)})
    hearth_sh_files.sort(key=lambda x: (-x["loc"], x["file"]))

    results = {
        "python_runtime": {
            "modules": len(mod_rows),
            "total_loc": sum(r["loc"] for r in mod_rows),
            "functions": len(fn_rows),
            "loc_histogram_200": dict(sorted(loc_hist.items())),
            "max_module_cap": max_mod_cap,
            "max_function_cap": max_fn_cap,
            "legacy_function_caps_count": len(legacy_fn_caps),
            "ceiling_hugging": {
                "modules_over_2000": len(mods_over_cap),
                "modules_ge_1800": len(mods_ge_1800),
                "modules_ge_1800_pct": round(len(mods_ge_1800) / len(mod_rows) * 100, 2),
                "modules_ge_1900": len(mods_ge_1900),
                "functions_250_to_299": len(fns_250_299),
                "functions_ge_300": len(fns_ge_300),
                "largest_modules": [
                    {"rel": r["rel"], "loc": r["loc"], "cog_c": r["total_cog_c"]}
                    for r in sorted(mod_rows, key=lambda x: -x["loc"])[:12]
                ],
            },
            "complexity_distribution": {
                "cc_gt_15": len(cc_gt_15),
                "cc_gt_15_pct": round(len(cc_gt_15) / len(fn_rows) * 100, 2),
                "cc_gt_25": len(cc_gt_25),
                "cc_gt_25_pct": round(len(cc_gt_25) / len(fn_rows) * 100, 2),
                "cog_c_gt_15": len(cog_gt_15),
                "cog_c_gt_15_pct": round(len(cog_gt_15) / len(fn_rows) * 100, 2),
                "cog_c_gt_25": len(cog_gt_25),
                "cog_c_gt_25_pct": round(len(cog_gt_25) / len(fn_rows) * 100, 2),
                "cog_c_gt_50": len(cog_gt_50),
                "cog_c_gt_50_pct": round(len(cog_gt_50) / len(fn_rows) * 100, 2),
                "cog_c_gt_100": len(cog_gt_100),
                "cog_c_gt_100_pct": round(len(cog_gt_100) / len(fn_rows) * 100, 2),
                "max_nesting_ge_6": sum(1 for r in fn_rows if r["max_nesting"] >= 6),
            },
            "loc_gate_blind_spots": {
                "cog50_total": len(cog_gt_50),
                "cog50_passing_loc_cap": len(cog50_passing_loc),
                "cog50_fnr_pct": round(len(cog50_passing_loc) / max(1, len(cog_gt_50)) * 100, 2),
                "cog25_total": len(cog_gt_25),
                "cog25_passing_loc_cap": len(cog25_passing_loc),
                "cog25_fnr_pct": round(len(cog25_passing_loc) / max(1, len(cog_gt_25)) * 100, 2),
                "cc25_total": len(cc_gt_25),
                "cc25_passing_loc_cap": len(cc25_passing_loc),
                "cc25_fnr_pct": round(len(cc25_passing_loc) / max(1, len(cc_gt_25)) * 100, 2),
                "pearson_loc_vs_cogc": round(pearson_r(fn_locs, fn_cogs), 4),
                "spearman_loc_vs_cogc": round(spearman_rho(fn_locs, fn_cogs), 4),
                "pearson_loc_vs_cc": round(pearson_r(fn_locs, fn_ccs), 4),
                "spearman_loc_vs_cc": round(spearman_rho(fn_locs, fn_ccs), 4),
            },
            "top_15_functions_by_cog_c": fn_rows[:15],
            "top_12_modules_by_cog_c": mod_rows[:12],
        },
        "rust_workspace": {
            "files": len(rs_files),
            "total_loc": sum(r["loc"] for r in rs_files),
            "total_functions": total_rs_fns,
            "max_file_cap": budgets["max_rust_file_loc"],
            "files_over_2500": len(rs_over_2500),
            "files_ge_2250": len(rs_ge_2250),
            "files_ge_2250_pct": round(len(rs_ge_2250) / len(rs_files) * 100, 2),
            "files_ge_2000": len(rs_ge_2000),
            "unsafe_token_occurrences": total_unsafe,
            "files_with_unsafe_token": files_with_unsafe,
            "files_with_forbid_unsafe": files_forbid_unsafe,
            "unwrap_occurrences": total_unwrap,
            "long_functions_ge_200": len(rs_long_fns),
            "long_functions_ge_300": sum(1 for r in rs_long_fns if r["loc"] >= 300),
            "top_15_long_functions": rs_long_fns[:15],
            "top_10_largest_files": rs_files[:10],
        },
        "c11_and_ebpf": {
            "files": len(c_files),
            "total_loc": sum(r["loc"] for r in c_files),
            "bpf_files": sum(1 for r in c_files if r["is_bpf"]),
            "bpf_loc": sum(r["loc"] for r in c_files if r["is_bpf"]),
            "c_files_gt_2000": sum(1 for r in c_files if r["loc"] > 2000),
            "c_files_gt_2500": sum(1 for r in c_files if r["loc"] > 2500),
            "top_15_files": c_files[:15],
        },
        "shell_and_governance_tooling": {
            "root_install_hearthav_sh_loc": install_sh_loc,
            "hearthav_sh_count": len(hearth_sh_files),
            "hearthav_sh_total_loc": sum(x["loc"] for x in hearth_sh_files),
            "top_5_hearthav_sh": hearth_sh_files[:5],
            "governance_tools": gov_files,
        },
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    pr = results["python_runtime"]
    print(f"  Python: {pr['modules']} mods, {pr['functions']} fns, >=1800 LOC={pr['ceiling_hugging']['modules_ge_1800']} ({pr['ceiling_hugging']['modules_ge_1800_pct']}%), >=1900 LOC={pr['ceiling_hugging']['modules_ge_1900']}")
    print(f"  CogC>50: {pr['complexity_distribution']['cog_c_gt_50']}, passing <300 LOC cap: {pr['loc_gate_blind_spots']['cog50_passing_loc_cap']} (FNR={pr['loc_gate_blind_spots']['cog50_fnr_pct']}%)")
    print(f"  CC>25: {pr['complexity_distribution']['cc_gt_25']}, passing <300 LOC cap: {pr['loc_gate_blind_spots']['cc25_passing_loc_cap']} (FNR={pr['loc_gate_blind_spots']['cc25_fnr_pct']}%)")
    rs = results["rust_workspace"]
    print(f"  Rust: {rs['files']} files, >=2250={rs['files_ge_2250']}, fn>=300 LOC={rs['long_functions_ge_300']}, fn>=200 LOC={rs['long_functions_ge_200']}")
    print(f"  C/eBPF: {results['c11_and_ebpf']['files']} files, >2500 LOC={results['c11_and_ebpf']['c_files_gt_2500']}, install-hearthav.sh={install_sh_loc} LOC")


if __name__ == "__main__":
    main()
