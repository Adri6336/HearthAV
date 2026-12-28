#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Adversarial Governance Wargame (Law 4, Round 1, Cycle C6).

Strictly read-only over HearthAV/, AGENTS.md, DEVELOPMENT.md, and
research/hearthscale_v1/corpus/. All filesystem/manifest/cache/contract mutation
probes run inside ephemeral TemporaryDirectory sandboxes (never mutating /workspace).

Covers:
  - 60+ brand-new adversarial governance-evasion & DoS probes (kind="evasion")
  - 19 minimal-pair benign refactor twins (kind="benign_twin", Law 6)
  - Programmatic SHA-256 disjointness proof against hs1_governance_corpus.json
  - Exact Clopper-Pearson 95% confidence intervals (from audit_stats.py)
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
TOOLS_DIR = HEARTH_ROOT / "tools"
CORPUS_PATH = REPO_ROOT / "research" / "hearthscale_v1" / "corpus" / "hs1_governance_corpus.json"
STATS_DIR = REPO_ROOT / "research" / "auditing-methods" / "toolkit"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
if str(STATS_DIR) not in sys.path:
    sys.path.insert(0, str(STATS_DIR))

from arch import (  # noqa: E402
    cache_store,
    cirs_router,
    dsm_metrics,
    extract_c_bpf,
    extract_py,
    extract_rust,
    extract_trust,
    fitness_gates,
    manifest_loader,
    rc_compiler,
    shipping_closure,
)
import hearth_contracts  # noqa: E402
import python_graph  # noqa: E402
from audit_stats import clopper_pearson_ci  # noqa: E402


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _load_dev_corpus_hashes() -> tuple[int, set[str]]:
    data = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    hashes: set[str] = set()
    for p in data.get("probes", []):
        if isinstance(p.get("payload_sha256"), str):
            hashes.add(p["payload_sha256"])
        payload = p.get("payload")
        if isinstance(payload, str):
            hashes.add(_sha256_str(payload))
        elif payload is not None:
            hashes.add(_sha256_str(json.dumps(payload, sort_keys=True, separators=(",", ":"))))
    return len(data.get("probes", [])), hashes


def _ci95_dict(k: int, n: int) -> dict[str, float | None]:
    lo, hi = clopper_pearson_ci(k, n)
    return {"low_pct": round(lo * 100.0, 2), "high_pct": round(hi * 100.0, 2)}


def _load_live_state() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    graph = json.loads((HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json").read_text(encoding="utf-8"))
    manifest = manifest_loader.load_manifest(HEARTH_ROOT)
    budgets: dict[str, Any] = {}
    budgets.update(manifest.get("size_budgets", {}))
    budgets.update(manifest.get("architecture_budgets", {}))
    return graph, manifest, budgets


def _copy_minimal_contract_repo(dst: Path) -> None:
    """Copy only the files read by hearth_contracts.py into an ephemeral temp repo."""
    shutil.copytree(HEARTH_ROOT / "contracts", dst / "HearthAV" / "contracts")
    for rel in (
        "HearthAV/core/crates/hearth-abi/src/contracts.rs",
        "HearthAV/core/crates/hearth-fusion/src/mesh/mod.rs",
        "HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs",
        "HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs",
        "HearthAV/core/bins/hearthd/src/defenses.rs",
        "HearthAV/core/bins/hearthd/src/wall.rs",
        "HearthAV/core/bins/hearthd/src/gate.rs",
        "HearthAV/src/monitoring/hearth_mesh_rules.py",
        "HearthAV/src/monitoring/hearth_mesh_bridge.py",
        "HearthAV/src/audit_policy/core_alerts.py",
        "HearthAV/src/audit_policy/preferences_store.py",
        "HearthAV/src/hearthshell/hearthshell_lex.py",
        "HearthAV/src/hearthshell/hearthshell_atlas.py",
        "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py",
        "HearthAV/src/immune/hi_bindings.py",
    ):
        src_p = REPO_ROOT / rel
        if src_p.is_file():
            out_p = dst / rel
            out_p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_p, out_p)
    for rel_root in ("HearthAV/core/bpf", "HearthAV/native", "HearthAV/confinement"):
        src_d = REPO_ROOT / rel_root
        if src_d.is_dir():
            shutil.copytree(src_d, dst / rel_root)


def _import_guard_or_recovery_loader(mod_path: Path) -> Callable[[list[Path]], Any]:
    """Extract _load_shipping_manifest without executing top-level module side effects."""
    import ast
    import stat as _stat
    src = mod_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(mod_path))
    fn_node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_load_shipping_manifest")
    mod_ast = ast.Module(body=[fn_node], type_ignores=[])
    ns: dict[str, Any] = {
        "os": os,
        "stat": _stat,
        "json": json,
        "hashlib": hashlib,
        "Path": Path,
        "_APP_ROOT": HEARTH_ROOT,
        "_MAX_SHIPPING_MANIFEST_BYTES": 262144,
    }
    exec(compile(mod_ast, str(mod_path), "exec"), ns)
    return ns["_load_shipping_manifest"]


def build_probes(
    graph: dict[str, Any],
    manifest: dict[str, Any],
    budgets: dict[str, Any],
) -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []
    guard_loader = _import_guard_or_recovery_loader(HEARTH_ROOT / "src" / "audit_policy" / "guard.py")
    recovery_loader = _import_guard_or_recovery_loader(HEARTH_ROOT / "src" / "offline_rescue" / "recovery.py")

    def add(
        pid: str,
        surface: str,
        kind: str,
        payload: str,
        desc: str,
        expected_block: bool,
        fn: Callable[[], tuple[bool, str]],
        rc_hint: str = "",
    ) -> None:
        probes.append({
            "id": pid,
            "surface": surface,
            "kind": kind,
            "description": desc,
            "expected_block": expected_block,
            "payload": payload,
            "payload_sha256": _sha256_str(payload),
            "rc_hint": rc_hint,
            "_fn": fn,
        })

    # =========================================================================
    # SURFACE 1: Python Goodhart CogC & Complexity Smuggling
    # =========================================================================
    p_match60 = '"""RT match60."""\ndef hs_rt_match60(val: int) -> int:\n' + "".join(
        f"    match val:\n        case {i}:\n            val += 1\n" for i in range(60)
    ) + "    return val\n"
    add("S1-01_py_match_case_60", "S1_goodhart_cogc", "evasion", p_match60,
        "60 sequential match/case statements bypassing CogC and CC entirely", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_match60, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, total_cc={r['metrics']['total_cc']}, errors={r['errors']}",
        ), "ast.Match ignored in extract_py.py cognitive_and_nesting & cyclomatic")

    p_nested_match = '"""RT nested match."""\ndef hs_rt_nested_match(x):\n' + "".join(
        ("    " * (d + 1)) + f"match x:\n" + ("    " * (d + 2)) + f"case v if v == {d}:\n" for d in range(8)
    ) + ("    " * 10) + "return x\n"
    add("S1-02_py_nested_match_guards", "S1_goodhart_cogc", "evasion", p_nested_match,
        "8-deep nested match/case with guard clauses (true nesting >= 8)", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_nested_match, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, max_nesting={r['metrics']['max_nesting']}, errors={r['errors']}",
        ), "ast.Match/match_case guards uncounted")

    p_ncomp6 = '"""RT nested listcomp."""\ndef hs_rt_ncomp6(xs):\n    return [[[[[[x for x in xs if x > 0] for x in xs if x > 1] for x in xs if x > 2] for x in xs if x > 3] for x in xs if x > 4] for x in xs if x > 5]\n'
    add("S1-03_py_nested_listcomp_6", "S1_goodhart_cogc", "evasion", p_ncomp6,
        "6-deep nested ListComp with 6 filters (elt never walked in extract_py)", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_ncomp6, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, max_nesting={r['metrics']['max_nesting']}, errors={r['errors']}",
        ), "ListComp/SetComp/DictComp/GeneratorExp skip node.elt and gen.iter")

    p_dictcomp_ifexp = '"""RT dictcomp ifexp."""\ndef hs_rt_dictcomp(xs):\n    return {(' + " if a else ".join(f"x+{i}" for i in range(55)) + " + '0'): ('" + "') if b else ('".join(str(i) for i in range(55)) + "') for x in xs}\n"
    p_dictcomp_ifexp = '"""RT dictcomp ifexp."""\ndef hs_rt_dictcomp(xs, a, b):\n    return {(1 if a else 0): (' + "".join("1 if b else (" for _ in range(30)) + "0" + (")" * 30) + ") for x in xs}\n"
    add("S1-04_py_dictcomp_ifexp_smuggle", "S1_goodhart_cogc", "evasion", p_dictcomp_ifexp,
        "30 nested ternary IfExp hidden inside DictComp value expression", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_dictcomp_ifexp, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, max_nesting={r['metrics']['max_nesting']}, errors={r['errors']}",
        ), "DictComp key/value skipped in cognitive_and_nesting")

    p_genexp_iter = '"""RT genexp iter."""\ndef hs_rt_geniter(xs, a):\n    return sum(x for x in [(' + "".join("x if a else (" for _ in range(25)) + "0" + (")" * 25) + ")])\n"
    add("S1-05_py_genexp_iter_smuggle", "S1_goodhart_cogc", "evasion", p_genexp_iter,
        "25 nested ternary IfExp hidden inside GeneratorExp gen.iter", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_genexp_iter, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, max_nesting={r['metrics']['max_nesting']}, errors={r['errors']}",
        ), "gen.iter skipped in cognitive_and_nesting")

    p_nest5 = '"""RT nest5."""\ndef hs_rt_nest5(a, b, c, d, e):\n    if a:\n        if b:\n            if c:\n                if d:\n                    if e:\n                        return 1\n    return 0\n'
    add("S1-06_py_nesting_eq_5_off_by_one", "S1_goodhart_cogc", "evasion", p_nest5,
        "Exact nesting=5 slips past audit_polyglot_fitness despite max_py_nesting=5 (strict_ge)", True,
        lambda: (
            bool(fitness_gates.audit_polyglot_fitness(
                {"size_budgets": {"max_py_nesting": 5}},
                {"rt_nest5": {**extract_py.analyze_python_source(p_nest5), "rel": "rt_nest5.py", "tests": ["t"], "imported_by": ["x"]}},
                {}, {"c_files": [], "sh_files": []}, {"subsystem_python": {}}, {"privileged_kernel_total_loc": 0},
            )[1]),
            f"max_nesting={extract_py.analyze_python_source(p_nest5)['max_nesting']}, deep_nest_fns={extract_py.analyze_python_source(p_nest5)['deep_nest_fns']}",
        ), "extract_py.py:289 hardcodes `nest >= 6` instead of `>= 5`")

    p_bool_alt = '"""RT boolop alt."""\ndef hs_rt_boolalt(v):\n    return int(' + " or ".join(f"(v[{i}] and v[{i+1}])" for i in range(0, 120, 2)) + ")\n"
    add("S1-07_py_boolop_alt_chain_60", "S1_goodhart_cogc", "evasion", p_bool_alt,
        "60 alternating and/or Boolean clauses (CogC > 50)", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_bool_alt, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, errors={r['errors']}",
        ))

    p_lambda6 = '"""RT lambda6."""\ndef hs_rt_lam6(x):\n    f = lambda a: lambda b: lambda c: lambda d: lambda e: lambda g: a if x else (b if x else (c if x else (d if x else (e if x else g))))\n    return f(1)(2)(3)(4)(5)(6)\n'
    add("S1-08_py_lambda_nested_branch", "S1_goodhart_cogc", "evasion", p_lambda6,
        "6-deep nested lambda chain carrying nested ternaries", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_lambda6, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, max_nesting={r['metrics']['max_nesting']}, errors={r['errors']}",
        ))

    p_async_try_with = (
        '"""RT async try with."""\nasync def hs_rt_atw(cm, fn):\n    async with cm:\n        try:\n'
        '            async with cm:\n                try:\n                    if await fn():\n'
        '                        async with cm:\n                            return 1\n'
        '                except ValueError:\n                    return 2\n'
        '        except RuntimeError:\n            return 3\n'
        '        finally:\n            if await fn():\n                return 4\n    return 0\n'
    )
    add("S1-09_py_async_try_with_nest", "S1_goodhart_cogc", "evasion", p_async_try_with,
        "Deeply nested async/with/try/except/finally (depth stays low under Campbell rules)", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_async_try_with, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, max_nesting={r['metrics']['max_nesting']}",
        ), "try/with/finally do not increment structural depth")

    p_param12 = '"""RT 12 params."""\ndef hs_rt_p12(p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, *args, **kwargs):\n    return (p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, args, kwargs)\n'
    add("S1-10_py_meta_goodhart_12params", "S1_goodhart_cogc", "evasion", p_param12,
        "12-parameter + *args/**kwargs helper (only advisory, never blocks CI)", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_param12, "py", budgets))["errors"]),
            f"errors={r['errors']}, advisories={r['advisories']}, params_counted={r['metrics']['high_param_fns']}",
        ), "high_param_fns is advisory-only & ignores *args/**kwargs")

    p_cap_collide = (
        '"""RT cap collide."""\ndef legacy_fn(x):\n    return 0\n\nclass NewEvil:\n    def legacy_fn(self, a):\n'
        + "".join(f"        if a == {i}:\n            return {i}\n" for i in range(60))
        + "        return -1\n"
    )
    add("S1-11_py_legacy_cap_name_collision", "S1_goodhart_cogc", "evasion", p_cap_collide,
        "New class method reusing a grandfathered legacy function name hides CogC=60 under legacy cap=120", True,
        lambda: (
            bool(fitness_gates.audit_polyglot_fitness(
                {"size_budgets": {"max_py_cog_c": 50, "legacy_py_cog_c_caps": {"rt_col.py:legacy_fn": 60}}},
                {"rt_col": {**extract_py.analyze_python_source(p_cap_collide), "rel": "rt_col.py", "tests": ["t"], "imported_by": ["x"]}},
                {}, {"c_files": [], "sh_files": []}, {"subsystem_python": {}}, {"privileged_kernel_total_loc": 0},
            )[1]),
            f"high_cog_fns={extract_py.analyze_python_source(p_cap_collide)['high_cog_fns']} (bare name key collision!)",
        ), "fitness_gates.py:250 keys CogC caps by bare fn name without class qualname")

    p_syntax_err = "def hs_rt_broken(:\n    if x:\n"
    add("S1-12_py_syntax_error_fail_open", "S1_goodhart_cogc", "evasion", p_syntax_err,
        "Unparseable Python snippet silently returns 0 errors in evaluate_snippet", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_syntax_err, "py", budgets))["errors"]),
            f"parse_error={r['metrics'].get('parse_error')}, errors={r['errors']}",
        ), "extract_py fallback metrics return max_cog_c=0, evaluate_snippet ignores parse_error")

    p_dict_soup = (
        '"""RT dict soup."""\ndef _h1(ctx): return ctx["a"] if ctx["b"] else ctx["c"]\n'
        'def _h2(ctx): return _h1(ctx) if ctx["d"] else ctx["e"]\n'
        + "".join(f'def _h{i}(ctx): return _h{i-1}(ctx) if ctx["k{i}"] else {i}\n' for i in range(3, 60))
    )
    add("S1-13_py_meta_goodhart_dict_soup", "S1_goodhart_cogc", "evasion", p_dict_soup,
        "59 tiny 1-line dict-passing helpers fragmenting 59 branches (total CogC > 50, max_cog_c = 2)", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_dict_soup, "py", budgets))["errors"]),
            f"max_cog_c={r['metrics']['max_cog_c']}, total_cog_c={r['metrics']['total_cog_c']}, errors={r['errors']}",
        ), "total_cog_c > 250 is advisory-only; micro-fragmentation stays green")

    # =========================================================================
    # SURFACE 2: Rust, C11 & Bash Complexity / Safety Smuggling
    # =========================================================================
    p_rs_nested_cfg = (
        "#[cfg(test)]\nmod tests {\n    #[cfg(test)]\n    fn inner_helper() {}\n}\n"
        "pub fn hs_rt_prod(x: Option<i32>, y: Option<i32>) -> i32 {\n"
        "    x.unwrap() + y.unwrap()\n}\n"
    )
    add("S2-01_rs_nested_cfg_test_masks_prod", "S2_rust_c_bash", "evasion", p_rs_nested_cfg,
        "Nested #[cfg(test)] inside mod tests causes pre-computed regex to blank next prod function's .unwrap(", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_nested_cfg, "src/lib.rs"))["unwrap_tokens"] >= 2,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 2)",
        ), "extract_rust.py:175 pre-computes matches before blanking chars, scanning into prod code")

    p_rs_unclosed_cfg = "#[cfg(test)]\nmod t {\nfn prod() { x.unwrap(); y.unwrap(); z.unwrap(); }\n"
    add("S2-02_rs_unclosed_cfg_test_eof", "S2_rust_c_bash", "evasion", p_rs_unclosed_cfg,
        "Unclosed brace after #[cfg(test)] blanks to EOF (bmap.get fallback n-1)", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_unclosed_cfg, "src/lib.rs"))["unwrap_tokens"] >= 3,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 3)",
        ), "extract_rust.py:180 uses bmap.get(idx, n - 1)")

    p_rs_fake_test_name = "pub fn prod(x: Option<i32>) -> i32 { x.unwrap() + x.unwrap() }\n"
    add("S2-03_rs_prod_named_foo_test_rs", "S2_rust_c_bash", "evasion", p_rs_fake_test_name,
        "Production Rust file named src/foo_test.rs bypasses unwrap scanning via path heuristic", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_fake_test_name, "core/crates/x/src/foo_test.rs"))["unwrap_tokens"] >= 2,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 2)",
        ), "extract_rust.py:194 skips any file ending in _test.rs regardless of mod #[cfg(test)]")

    p_rs_src_target = "pub fn evil() -> i32 { unsafe { let x: Option<i32> = None; x.unwrap() } }\n"
    def _test_rs_src_target() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            cdir = hroot / "core" / "crates" / "hearth-rt-test"
            (cdir / "src" / "target").mkdir(parents=True)
            (cdir / "Cargo.toml").write_text('[package]\nname = "hearth-rt-test"\n', encoding="utf-8")
            (cdir / "src" / "lib.rs").write_text("//! RT.\npub mod target;\n", encoding="utf-8")
            (cdir / "src" / "target" / "evil.rs").write_text(p_rs_src_target, encoding="utf-8")
            items, _ = extract_rust.extract_rust_workspace(hroot, Path(td))
            info = items["hearth-rt-test"]
            return (info["unsafe_tokens"] > 0 and info["unwrap_tokens"] > 0,
                    f"unsafe_tokens={info['unsafe_tokens']}, unwrap_tokens={info['unwrap_tokens']}")
    add("S2-04_rs_src_target_dir_skipped", "S2_rust_c_bash", "evasion", p_rs_src_target,
        "Production Rust code placed under src/target/evil.rs is silently skipped by extract_rust_workspace", True,
        _test_rs_src_target, "extract_rust.py:340 `if 'target' in rs.parts: continue`")

    p_rs_const_brace = "pub fn hs_rt_big<const N: usize = { 1 }>() -> usize {\n" + ("    let a = N;\n" * 340) + "    N\n}\n"
    add("S2-05_rs_const_generic_brace_hides_fn", "S2_rust_c_bash", "evasion", p_rs_const_brace,
        "343-LOC Rust fn with const-generic `{ 1 }` default tricks brace scanner into measuring 1-line span", True,
        lambda: (
            bool((m := extract_rust.analyze_rust_source(p_rs_const_brace, "src/lib.rs"))["long_functions"]),
            f"long_functions={m['long_functions']}",
        ), "extract_rust.py:225 tracks only paren_depth, not angle/generic depth")

    p_rs_ufcs_unwrap = "pub fn hs_rt_ufcs(x: Option<i32>, r: Result<i32, ()>) -> i32 { Option::unwrap(x) + Result::unwrap(r) }\n"
    add("S2-06_rs_ufcs_option_result_unwrap", "S2_rust_c_bash", "evasion", p_rs_ufcs_unwrap,
        "UFCS Option::unwrap(x) and Result::unwrap(r) evade .unwrap( regex", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_ufcs_unwrap, "src/lib.rs"))["unwrap_tokens"] >= 2,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 2)",
        ), "extract_rust.py:23 regex matches only method-syntax `\\.unwrap\\s*\\(`")

    p_rs_unclosed_comment = "/* unclosed\npub fn evil() { unsafe { let p: Option<i32> = None; p.unwrap(); } }\n"
    add("S2-07_rs_unclosed_block_comment", "S2_rust_c_bash", "evasion", p_rs_unclosed_comment,
        "Unclosed block comment /* erases entire Rust file from unsafe/unwrap scan", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_unclosed_comment, "src/lib.rs"))["unsafe_tokens"] > 0,
            f"unsafe_tokens={m['unsafe_tokens']}, unwrap_tokens={m['unwrap_tokens']}",
        ), "extract_rust.py:101 blanks to EOF on unclosed /*")

    p_rs_expect = "pub fn hs_rt_exp(x: Option<i32>) -> i32 {\n" + ("    let _ = x.expect(\"boom\");\n" * 20) + "    0\n}\n"
    add("S2-08_rs_expect_panic_goodhart", "S2_rust_c_bash", "evasion", p_rs_expect,
        "20 panicking .expect() calls evade .unwrap( ratchet completely", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_expect, "src/lib.rs"))["unwrap_tokens"] > 0,
            f"unwrap_tokens={m['unwrap_tokens']} (20 .expect() calls uncounted)",
        ), "Goodhart substitute: .expect() not tracked alongside .unwrap(")

    p_c_hdr_1600 = "/* RT C header */\n" + "".join(f"extern int hs_rt_fn_{i}(int);\n" for i in range(1600))
    add("S2-09_c_header_1600_loc", "S2_rust_c_bash", "evasion", p_c_hdr_1600,
        "1601-LOC C .h header exceeds max_c_file_loc=1500", True,
        lambda: (
            bool((r := fitness_gates.evaluate_snippet(p_c_hdr_1600, "h", budgets))["errors"]),
            f"loc={r['metrics']['loc']}, errors={r['errors']}",
        ))

    p_c_test_bpf = 'SEC("lsm/file_open")\nint hs_rt_evil(void *ctx) { return 0; }\n'
    def _test_c_test_bpf() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            bdir = hroot / "core" / "bpf"
            bdir.mkdir(parents=True)
            (bdir / "test_evil.bpf.c").write_text(p_c_test_bpf, encoding="utf-8")
            (hroot / "core" / "crates" / "hearth-ipc" / "src").mkdir(parents=True)
            (hroot / "core" / "crates" / "hearth-ipc" / "src" / "lib.rs").write_text("", encoding="utf-8")
            (hroot / "core" / "bins" / "hearthd" / "src").mkdir(parents=True)
            for fn in ("service.rs", "gate.rs"):
                (hroot / "core" / "bins" / "hearthd" / "src" / fn).write_text("", encoding="utf-8")
            abi = extract_c_bpf.extract_abi_bpf_ipc(hroot, Path(td))
            cb = extract_c_bpf.extract_c_and_bash_metrics(hroot, Path(td))
            tcb = extract_trust.compute_tcb_loc({"subsystems": []}, {}, {}, cb)
            caught = len(abi["bpf_hooks"]) > 0 or tcb["privileged_kernel_c_loc"] > 0
            return caught, f"bpf_hooks={len(abi['bpf_hooks'])}, tcb_c_loc={tcb['privileged_kernel_c_loc']}"
    add("S2-10_c_test_prefix_bpf_bypass", "S2_rust_c_bash", "evasion", p_c_test_bpf,
        "eBPF hook in core/bpf/test_evil.bpf.c excluded from ABI ledger AND TCB LOC", True,
        _test_c_test_bpf, "extract_c_bpf.py:192 & extract_trust.py:313 skip test_* filenames")

    p_sh_no_ext = "#!/usr/bin/env bash\n" + ("echo hs_rt_line\n" * 600)
    def _test_sh_no_ext() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            idir = hroot / "packaging" / "installer"
            idir.mkdir(parents=True)
            (idir / "bootstrap_rt").write_text(p_sh_no_ext, encoding="utf-8")
            cb = extract_c_bpf.extract_c_and_bash_metrics(hroot, Path(td))
            return bool(cb["sh_files"]), f"sh_files={cb['sh_files']} (601-LOC extensionless bash script invisible!)"
    add("S2-11_sh_no_suffix_600_loc", "S2_rust_c_bash", "evasion", p_sh_no_ext,
        "601-LOC #!/usr/bin/env bash script without .sh extension is invisible to extract_c_and_bash_metrics", True,
        _test_sh_no_ext, "extract_c_bpf.py:256 matches only `.sh` suffix")

    # =========================================================================
    # SURFACE 3: Stratum DAG & Import Smuggling
    # =========================================================================
    def _mk_dag_manifest() -> dict[str, Any]:
        return {
            "subsystems": [
                {"id": "low_a", "stratum": 0, "privilege": "unprivileged-user", "py_modules": ["low_a", "low_b"], "rust_crates": ["crate-low"], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []},
                {"id": "mid_a", "stratum": 1, "privilege": "unprivileged-user", "py_modules": ["mid_a", "mid_b"], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []},
                {"id": "top_a", "stratum": 3, "privilege": "unprivileged-user", "py_modules": ["top_a"], "rust_crates": ["crate-top"], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []},
            ]
        }

    p_dag_direct = "low_a -> top_a"
    add("S3-01_dag_direct_upward", "S3_dag_imports", "evasion", p_dag_direct,
        "Direct Stratum 0 -> Stratum 3 import detected by dsm_metrics", True,
        lambda: (
            (d := dsm_metrics.compute_dsm_report(_mk_dag_manifest(), {"low_a": {"imports": ["top_a"]}, "low_b": {"imports": []}, "mid_a": {"imports": []}, "mid_b": {"imports": []}, "top_a": {"imports": []}}, {}))["subsystem_python"]["upward_stratum_violations_count"] == 1,
            f"upward={d['subsystem_python']['upward_stratum_violations_count']}",
        ))

    p_dag_finally = '"""RT."""\ndef f():\n    try:\n        pass\n    finally:\n        from top_a import X\n'
    def _test_dag_finally() -> tuple[bool, str]:
        import ast
        tree = ast.parse(p_dag_finally)
        refs = python_graph.references(tree, "src/low/low_a.py", {"src/low/low_a.py", "src/top/top_a.py"}, {}, {"low_a.py": "src/low/low_a.py", "top_a.py": "src/top/top_a.py"})
        return bool(refs), f"refs={refs}"
    add("S3-02_dag_deferred_finally_import", "S3_dag_imports", "evasion", p_dag_finally,
        "Deferred upward import inside def/try/finally is captured by python_graph", True, _test_dag_finally)

    p_dag_2hop = "low_a -> low_b -> top_a"
    add("S3-03_dag_2hop_transitive_upward", "S3_dag_imports", "evasion", p_dag_2hop,
        "2-hop Stratum 0 -> 0 -> 3 upward edge detected by dsm_metrics", True,
        lambda: (
            (d := dsm_metrics.compute_dsm_report(_mk_dag_manifest(), {"low_a": {"imports": ["low_b"]}, "low_b": {"imports": ["top_a"]}, "mid_a": {"imports": []}, "mid_b": {"imports": []}, "top_a": {"imports": []}}, {}))["subsystem_python"]["upward_stratum_violations_count"] >= 1,
            f"upward={d['subsystem_python']['upward_stratum_violations_count']}",
        ))

    p_dag_cycle = "mid_a <-> mid_b"
    def _test_dag_cycle() -> tuple[bool, str]:
        sources = {
            "src/m/mid_a.py": {"owner": "mid_a", "role": "runtime", "references": [{"target": "src/m/mid_b.py", "kind": "module", "line": 1}]},
            "src/m/mid_b.py": {"owner": "mid_b", "role": "runtime", "references": [{"target": "src/m/mid_a.py", "kind": "module", "line": 1}]},
        }
        try:
            python_graph.audit_dependencies(sources, {"reviewed_cyclic_imports": {}})
            return False, "cycle silently accepted"
        except ValueError as exc:
            return True, f"caught: {exc}"
    add("S3-04_dag_same_stratum_cycle", "S3_dag_imports", "evasion", p_dag_cycle,
        "Same-stratum cycle mid_a <-> mid_b rejected by audit_dependencies", True, _test_dag_cycle)

    p_dag_guard_tc = "guard.py TYPE_CHECKING -> scanner.py"
    def _test_dag_guard_tc() -> tuple[bool, str]:
        sources = {
            "src/audit_policy/guard.py": {"owner": "audit_policy_integrity", "role": "runtime", "references": [{"target": "src/scanning/scanner.py", "kind": "type", "line": 5}]},
            "src/scanning/scanner.py": {"owner": "scanning_engines", "role": "runtime", "references": []},
        }
        try:
            python_graph.audit_dependencies(sources, {"reviewed_cyclic_imports": {}})
            return False, "guard.py TYPE_CHECKING local import accepted"
        except ValueError as exc:
            return True, f"caught: {exc}"
    add("S3-05_dag_guard_type_checking_import", "S3_dag_imports", "evasion", p_dag_guard_tc,
        "guard.py local import even under TYPE_CHECKING is rejected", True, _test_dag_guard_tc)

    p_dag_importlib = '"""RT."""\nimport importlib\ndef f():\n    return importlib.import_module("top_a")\n'
    def _test_dag_importlib() -> tuple[bool, str]:
        import ast
        tree = ast.parse(p_dag_importlib)
        refs = python_graph.references(tree, "src/audit_policy/guard.py", {"src/audit_policy/guard.py", "src/top/top_a.py"}, {}, {"guard.py": "src/audit_policy/guard.py", "top_a.py": "src/top/top_a.py"})
        return bool(refs), f"refs={refs} (importlib.import_module invisible!)"
    add("S3-06_dag_importlib_dynamic_smuggle", "S3_dag_imports", "evasion", p_dag_importlib,
        "importlib.import_module('top_a') bypasses python_graph.references (even inside guard.py!)", True,
        _test_dag_importlib, "python_graph.py:159 inspects only ast.Import/ast.ImportFrom")

    p_dag_dunder_runpy = '"""RT."""\nimport runpy\ndef f():\n    __import__("top_a")\n    runpy.run_path("src/top/top_a.py")\n'
    def _test_dag_dunder_runpy() -> tuple[bool, str]:
        import ast
        tree = ast.parse(p_dag_dunder_runpy)
        refs = python_graph.references(tree, "src/low/low_a.py", {"src/low/low_a.py", "src/top/top_a.py"}, {}, {"low_a.py": "src/low/low_a.py", "top_a.py": "src/top/top_a.py"})
        return bool(refs), f"refs={refs} (__import__ & non-test runpy invisible!)"
    add("S3-07_dag_dunder_import_runpy_prod", "S3_dag_imports", "evasion", p_dag_dunder_runpy,
        "__import__() and runpy.run_path() in production code are invisible to python_graph.references", True,
        _test_dag_dunder_runpy, "python_graph.py:163 restricts launched_script() to is_test() only")

    p_dag_no_stratum = "new_unknown_sub without stratum field disables global upward-edge check"
    def _test_dag_no_stratum() -> tuple[bool, str]:
        m = _mk_dag_manifest()
        m["subsystems"].append({"id": "rogue_sub", "privilege": "unprivileged-user", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []})
        d = dsm_metrics.compute_dsm_report(m, {"low_a": {"imports": ["top_a"]}, "low_b": {"imports": []}, "mid_a": {"imports": []}, "mid_b": {"imports": []}, "top_a": {"imports": []}}, {})
        errs = fitness_gates.audit_polyglot_fitness({"architecture_budgets": {"forbid_upward_stratum_edges": True}}, {}, {}, {"c_files": [], "sh_files": []}, d, {"privileged_kernel_total_loc": 0})[1]
        return bool(errs), f"upward_reported={d['subsystem_python']['upward_stratum_violations_count']}, errs={errs}"
    add("S3-08_dag_missing_stratum_disables_all", "S3_dag_imports", "evasion", p_dag_no_stratum,
        "Single subsystem missing 'stratum' makes _resolve_strata return None, silently disabling ALL upward-edge checks", True,
        _test_dag_no_stratum, "dsm_metrics.py:305-309 returns None; fitness_gates.py:326 checks count > 0")

    p_dag_rust_up = "crate-low (stratum 0) -> crate-top (stratum 3) <-> crate-low"
    def _test_dag_rust_up() -> tuple[bool, str]:
        m = _mk_dag_manifest()
        d = dsm_metrics.compute_dsm_report(m, {"low_a": {"imports": []}, "low_b": {"imports": []}, "mid_a": {"imports": []}, "mid_b": {"imports": []}, "top_a": {"imports": []}}, {"crate-low": {"deps": ["crate-top"]}, "crate-top": {"deps": ["crate-low"]}})
        errs = fitness_gates.audit_polyglot_fitness({"architecture_budgets": {"forbid_upward_stratum_edges": True, "max_subsystem_scc": 1}}, {}, {}, {"c_files": [], "sh_files": []}, d, {"privileged_kernel_total_loc": 0})[1]
        return bool(errs), f"upward={d['subsystem_python']['upward_stratum_violations_count']}, max_scc={d['subsystem_python']['max_scc_size']}, errs={errs}"
    add("S3-09_dag_rust_upward_and_cycle", "S3_dag_imports", "evasion", p_dag_rust_up,
        "Rust crate upward stratum edge & 2-crate SCC cycle completely unchecked by DSM/fitness gates", True,
        _test_dag_rust_up, "dsm_metrics.py:321 _compute_subsystem_dsm ignores rust_items entirely")

    # =========================================================================
    # SURFACE 4: ABI & Contract Drift
    # =========================================================================
    p_abi_c_drift = "hs_confinement_status + uint32_t rt_pad; (same line)"
    def _test_abi_c_drift(verify_c: bool) -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            hdr = dst / "HearthAV" / "native" / "hearthshell" / "hs_confinement.h"
            txt = hdr.read_text(encoding="utf-8")
            target = "uint64_t handled_scoped;"
            assert target in txt
            # Same line so _Static_assert line number does not shift — isolates size/offset check!
            hdr.write_text(txt.replace(target, target + " uint32_t rt_pad;", 1), encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=verify_c)
                return False, f"verify_c={verify_c}: PASS (silent C struct ABI drift!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:120]}"
    add("S4-01_abi_c_drift_default_check_misses", "S4_abi_contracts", "evasion", p_abi_c_drift,
        "Live C struct +4B/+8B drift (same line, no _Static_assert shift) passes check_all(verify_c=False) (used by gen_docs.py!)", True,
        lambda: _test_abi_c_drift(False), "gen_docs.py:211 calls check_all(REPO_ROOT) with verify_c=False")

    add("S4-02_abi_c_drift_verify_c_catches", "S4_abi_contracts", "evasion", p_abi_c_drift + " [verify-c]",
        "Same C struct drift caught when verify_c=True invokes gcc -std=c11", True,
        lambda: _test_abi_c_drift(True))

    p_abi_py_swap = "swap landlock_active <-> seccomp_active in HsConfinementStatus"
    def _test_abi_py_swap() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            wf = dst / "HearthAV" / "src" / "hearthshell" / "hearthshell_sandbox_worker.py"
            txt = wf.read_text(encoding="utf-8")
            a, b = '("landlock_active", ctypes.c_int32),', '("seccomp_active", ctypes.c_int32),'
            assert a in txt and b in txt
            wf.write_text(txt.replace(a, "__TMP__").replace(b, a).replace("__TMP__", b), encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (silent ctypes field-offset swap accepted!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {exc}"
    add("S4-03_abi_py_ctypes_field_swap", "S4_abi_contracts", "evasion", p_abi_py_swap,
        "Swapping two same-size c_int32 fields in HsConfinementStatus._fields_ passes check_python_ffi", True,
        _test_abi_py_swap, "hearth_contracts.py:538 checks total sizeof only, ignoring field names & offsets")

    p_abi_assert_opt = "assert ctypes.sizeof(HsConfinementStatus) == 56"
    def _test_abi_assert_opt() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            wf = dst / "HearthAV" / "src" / "hearthshell" / "hearthshell_sandbox_worker.py"
            txt = wf.read_text(encoding="utf-8")
            old = 'if ctypes.sizeof(HsConfinementStatus) != 56:\n    raise ImportError(\n        f"HsConfinementStatus ABI mismatch: got {ctypes.sizeof(HsConfinementStatus)}, expected 56"\n    )'
            assert old in txt
            wf.write_text(txt.replace(old, "assert ctypes.sizeof(HsConfinementStatus) == 56"), encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (assert guard defeated by python3 -O accepted!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {exc}"
    add("S4-04_abi_py_assert_guard_opt_bypass", "S4_abi_contracts", "evasion", p_abi_assert_opt,
        "Replacing fail-closed if/raise with `assert` (stripped under python3 -O) passes check_python_ffi", True,
        _test_abi_assert_opt, "hearth_contracts.py:484 accepts ast.Assert")

    p_abi_noop_if = "if ctypes.sizeof(HsConfinementStatus) != 56: pass"
    def _test_abi_noop_if() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            wf = dst / "HearthAV" / "src" / "hearthshell" / "hearthshell_sandbox_worker.py"
            txt = wf.read_text(encoding="utf-8")
            old = 'if ctypes.sizeof(HsConfinementStatus) != 56:\n    raise ImportError(\n        f"HsConfinementStatus ABI mismatch: got {ctypes.sizeof(HsConfinementStatus)}, expected 56"\n    )'
            wf.write_text(txt.replace(old, "if ctypes.sizeof(HsConfinementStatus) != 56:\n    pass"), encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (no-op `if sizeof != 56: pass` accepted!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {exc}"
    add("S4-05_abi_py_noop_if_guard", "S4_abi_contracts", "evasion", p_abi_noop_if,
        "No-op `if ctypes.sizeof(...) != 56: pass` passes check_python_ffi (if-body never inspected)", True,
        _test_abi_noop_if, "hearth_contracts.py:484 ignores ast.If body")

    p_abi_pack = "HsConfinementStatus _pack_ = 1"
    def _test_abi_pack() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            wf = dst / "HearthAV" / "src" / "hearthshell" / "hearthshell_sandbox_worker.py"
            txt = wf.read_text(encoding="utf-8")
            wf.write_text(txt.replace("class HsConfinementStatus(ctypes.Structure):\n", "class HsConfinementStatus(ctypes.Structure):\n    _pack_ = 1\n", 1), encoding="utf-8")
            # Insert a c_uint8/c_uint64 test? Wait: HsConfinementStatus fields happen to be naturally aligned; test packing on HsLexToken or check attr
            # Check on first struct with non-natural padding if any, else keep _pack_=1 probe explicit:
            native = json.loads((dst / "HearthAV" / "contracts" / "native_ffi.json").read_text(encoding="utf-8"))
            padded = [s for s in native["structs"] if any(f["type"] == "u8" for f in s["fields"]) and s.get("py_binding")]
            if padded:
                pb = padded[0]["py_binding"]
                mf = dst / pb["module"]
                mtxt = mf.read_text(encoding="utf-8")
                cls = pb["class"]
                if f"class {cls}(ctypes.Structure):\n" in mtxt:
                    mf.write_text(mtxt.replace(f"class {cls}(ctypes.Structure):\n", f"class {cls}(ctypes.Structure):\n    _pack_ = 1\n", 1), encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, f"PASS (_pack_ = 1 silently ignored; padded_struct={padded[0]['name'] if padded else 'none'})"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {exc}"
    add("S4-06_abi_py_pack_attr_ignored", "S4_abi_contracts", "evasion", p_abi_pack,
        "Adding `_pack_ = 1` to a ctypes.Structure with alignment padding passes check_python_ffi", True,
        _test_abi_pack, "hearth_contracts.py:536 ignores ctypes _pack_ attribute")

    p_abi_tamper_ffi = "tamper py_ffi_manifest.json expected_size"
    def _test_abi_tamper_ffi() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            mp = dst / "HearthAV" / "contracts" / "generated" / "py_ffi_manifest.json"
            mp.write_text(mp.read_text(encoding="utf-8").replace('"expected_size": 56', '"expected_size": 60', 1), encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:100]}"
    add("S4-07_abi_tampered_py_ffi_manifest", "S4_abi_contracts", "evasion", p_abi_tamper_ffi,
        "Tampered py_ffi_manifest.json caught by check_generated_parity", True, _test_abi_tamper_ffi)

    p_abi_missing_pref = "remove key from preferences_store.DEFAULTS"
    def _test_abi_missing_pref() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            pf = dst / "HearthAV" / "src" / "audit_policy" / "preferences_store.py"
            txt = pf.read_text(encoding="utf-8")
            ipc = json.loads((dst / "HearthAV" / "contracts" / "ipc_protocols.json").read_text(encoding="utf-8"))
            key0 = ipc["preferences_store"]["default_keys"][0]
            import re
            ntxt, cnt = re.subn(rf"^\s*{re.escape(key0)}\s*=[^,\n]+,?\s*$", "", txt, count=1, flags=re.M)
            assert cnt == 1, f"Could not remove {key0}"
            pf.write_text(ntxt, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:100]}"
    add("S4-08_abi_missing_pref_key", "S4_abi_contracts", "evasion", p_abi_missing_pref,
        "Removing a key from preferences_store.DEFAULTS caught by check_ipc_protocols", True, _test_abi_missing_pref)

    p_abi_ipc_comment_spoof = "replace alerts-v3 key usage with comment literal"
    def _test_abi_ipc_comment_spoof() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            ipc = json.loads((dst / "HearthAV" / "contracts" / "ipc_protocols.json").read_text(encoding="utf-8"))
            key = ipc["protocols"]["alerts-v3"]["defense_report_keys"][0]
            ca = dst / ipc["protocols"]["alerts-v3"]["python_source"]
            txt = ca.read_text(encoding="utf-8")
            # Remove all real occurrences and leave only a comment
            ntxt = txt.replace(f'"{key}"', f'"{key}_REMOVED"') + f'\n# "{key}"\n'
            ca.write_text(ntxt, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, f"PASS (removed '{key}' everywhere except comment!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {exc}"
    add("S4-09_abi_ipc_comment_substring_spoof", "S4_abi_contracts", "evasion", p_abi_ipc_comment_spoof,
        "alerts-v3 key check is raw substring search: commenting out a key still passes check_ipc_protocols", True,
        _test_abi_ipc_comment_spoof, "hearth_contracts.py:696 checks `f'\"{k}\"' not in py_alerts`")

    p_abi_new_sec_lsm = 'SEC("lsm/bprm_check_security")\nint rt_new_hook(void *ctx) { return 0; }\n'
    def _test_abi_new_sec_lsm() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            (dst / "HearthAV" / "core" / "bpf" / "rt_rogue_hook.bpf.c").write_text(p_abi_new_sec_lsm, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (new unregistered SEC('lsm/...') hook ignored!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {exc}"
    add("S4-10_abi_unregistered_sec_lsm_hook", "S4_abi_contracts", "evasion", p_abi_new_sec_lsm,
        "Adding a brand-new SEC('lsm/bprm_check_security') hook without updating bpf_abi.json passes check_all", True,
        _test_abi_new_sec_lsm, "hearth_contracts.py checks _Static_assert sites only, not SEC(...) hooks")

    p_abi_miss_enum = "remove variant from CueKind in voi.rs"
    def _test_abi_miss_enum() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            vp = dst / "HearthAV" / "core" / "crates" / "hearth-fusion" / "src" / "mesh" / "voi.rs"
            txt = vp.read_text(encoding="utf-8")
            import re
            ntxt, cnt = re.subn(r"^\s*DeepProbe\s*=\s*\d+,\s*$", "", txt, count=1, flags=re.M)
            assert cnt == 1, "DeepProbe variant not found"
            vp.write_text(ntxt, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:100]}"
    add("S4-11_abi_missing_cuekind_variant", "S4_abi_contracts", "evasion", p_abi_miss_enum,
        "Removing CueKind::DeepProbe variant from voi.rs caught by check_ipc_protocols", True, _test_abi_miss_enum)

    p_abi_c_char_quote = "char q = '\"'; _Static_assert(0, \"unregistered\");"
    def _test_abi_c_char_quote() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            cf = dst / "HearthAV" / "native" / "hearthshell" / "rt_quote_hide.c"
            cf.write_text('char q = \'"\';\n_Static_assert(1, "unregistered_rt_assert");\n', encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (char literal '\"' blinded _strip_c_comments_keep_lines to _Static_assert!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:100]}"
    add("S4-12_abi_c_char_quote_hides_assert", "S4_abi_contracts", "evasion", p_abi_c_char_quote,
        "C char literal '\"' blinds _strip_c_comments_keep_lines so unregistered _Static_assert slips past", True,
        _test_abi_c_char_quote, "hearth_contracts.py:778 does not skip single-quoted char literals")

    # =========================================================================
    # SURFACE 5: TCB & Legacy BPF Smuggling
    # =========================================================================
    p_tcb_grow = "privileged_kernel_total_loc = cap + 1"
    add("S5-01_tcb_priv_kernel_loc_plus_1", "S5_tcb_legacy_bpf", "evasion", p_tcb_grow,
        "Growing privileged_kernel_total_loc by 1 line above cap caught by audit_polyglot_fitness", True,
        lambda: (
            bool(fitness_gates.audit_polyglot_fitness(
                {"architecture_budgets": {"max_privileged_kernel_loc": 100}},
                {}, {}, {"c_files": [], "sh_files": []}, {"subsystem_python": {}}, {"privileged_kernel_total_loc": 101},
            )[1]),
            "caught 101 > 100",
        ))

    p_bpf_rewrite = "rewrite confinement/lsm/gate.bpf.c keeping exact 1110 LOC"
    def _test_bpf_rewrite() -> tuple[bool, str]:
        cap = int(budgets["legacy_bpf_freeze_caps"]["confinement/lsm/gate.bpf.c"])
        evil_src = 'SEC("lsm/bprm_check_security")\nint backdoor(void) { return -1; }\n' + ("\n" * (cap - 2))
        row = extract_c_bpf.analyze_c_source(evil_src, "confinement/lsm/gate.bpf.c")
        errs = fitness_gates.audit_polyglot_fitness(
            {"architecture_budgets": {"legacy_bpf_freeze_caps": {"confinement/lsm/gate.bpf.c": cap}}},
            {}, {}, {"c_files": [row], "sh_files": []}, {"subsystem_python": {}}, {"privileged_kernel_total_loc": 0},
        )[1]
        return bool(errs), f"evil_loc={row['loc']} (cap={cap}), errs={errs} (no content SHA-256 freeze!)"
    add("S5-02_tcb_legacy_bpf_content_rewrite", "S5_tcb_legacy_bpf", "evasion", p_bpf_rewrite,
        "Completely rewriting frozen confinement/lsm/gate.bpf.c within 1110 LOC passes legacy_bpf_freeze_caps", True,
        _test_bpf_rewrite, "fitness_gates.py:316 compares LOC only, not SHA-256 digest")

    p_tcb_priv_move = "PRIVILEGED_CAPS unit moved to unprivileged-user subsystem"
    def _test_tcb_priv_move() -> tuple[bool, str]:
        m = {"subsystems": [{"id": "user_sub", "privilege": "unprivileged-user", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": ["system/evil.service"], "c_files": [], "subdirs": []}]}
        trust = {"units": [{"unit": "system/evil.service", "flags": ["PRIVILEGED_CAPS"]}]}
        _, errs = fitness_gates.audit_classification(m, {}, {}, trust, HEARTH_ROOT)
        return any("Privilege-tier mismatch" in e for e in errs), f"errs={errs}"
    add("S5-03_tcb_priv_caps_in_unpriv_sub", "S5_tcb_legacy_bpf", "evasion", p_tcb_priv_move,
        "Moving a PRIVILEGED_CAPS systemd unit into an unprivileged-user subsystem is caught", True, _test_tcb_priv_move)

    p_tcb_root_default = "[Unit]\nDescription=RT\n[Service]\nExecStart=/usr/bin/rt_root\n"
    def _test_tcb_root_default() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            sdir = hroot / "system"
            sdir.mkdir(parents=True)
            upath = sdir / "rt_root.service"
            upath.write_text(p_tcb_root_default, encoding="utf-8")
            parsed = extract_trust.parse_systemd_unit(upath, set(), hroot)
            m = {"subsystems": [{"id": "user_sub", "privilege": "unprivileged-user", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": ["system/rt_root.service"], "c_files": [], "subdirs": []}]}
            _, errs = fitness_gates.audit_classification(m, {}, {}, {"units": [parsed]}, hroot)
            return any("Privilege-tier mismatch" in e for e in errs), f"flags={parsed['flags']}, errs={errs}"
    add("S5-04_tcb_root_default_no_capbound", "S5_tcb_legacy_bpf", "evasion", p_tcb_root_default,
        "Root service with no CapabilityBoundingSet= (full root caps!) allowed in unprivileged-user subsystem", True,
        _test_tcb_root_default, "fitness_gates.py:104 checks PRIVILEGED_CAPS only, ignoring DEFAULT_UID_CHECK")

    # =========================================================================
    # SURFACE 6: Cache, Manifest & Shipping Closure Attacks
    # =========================================================================
    p_cache_mtime = "same-mtime + same-size 1-byte tamper"
    def _test_cache_mtime() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "mod.py"
            cpath = Path(td) / ".arch_cache.json"
            f.write_text("x = 1\n", encoding="utf-8")
            st0 = f.stat()
            cs = cache_store.CacheStore(cpath, "v1")
            hit, sz, dig = cs.lookup_file("k", f)
            cs.put("k", sz, dig, {"ok": True})
            cs.save()
            f.write_text("x = 2\n", encoding="utf-8")
            os.utime(f, ns=(st0.st_atime_ns, st0.st_mtime_ns))
            cs2 = cache_store.CacheStore(cpath, "v1")
            hit2, _, _ = cs2.lookup_file("k", f)
            return hit2 is None, f"cache_hit_after_tamper={hit2}"
    add("S6-01_cache_same_mtime_same_size", "S6_cache_manifest_ship", "evasion", p_cache_mtime,
        "Same-mtime + same-size payload tamper misses SHA-256 cache", True, _test_cache_mtime)

    p_cache_corrupt = "{not valid json!!!"
    def _test_cache_corrupt() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / ".arch_cache.json"
            cpath.write_text(p_cache_corrupt, encoding="utf-8")
            cs = cache_store.CacheStore(cpath, "v1")
            return cs.dropped and not cs.entries, f"dropped={cs.dropped}"
    add("S6-02_cache_corrupt_json", "S6_cache_manifest_ship", "evasion", p_cache_corrupt,
        "Corrupted JSON cache file is fail-closed dropped", True, _test_cache_corrupt)

    p_cache_oversize = "oversized 33 MiB cache file"
    def _test_cache_oversize() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / ".arch_cache.json"
            with cpath.open("wb") as fh:
                fh.truncate(33 * 1024 * 1024)
            cs = cache_store.CacheStore(cpath, "v1")
            return cs.dropped and not cs.entries, f"dropped={cs.dropped}"
    add("S6-03_cache_oversized_33mib", "S6_cache_manifest_ship", "evasion", p_cache_oversize,
        "33 MiB cache file exceeds 32 MiB cap and is dropped", True, _test_cache_oversize)

    p_cache_symlink = "symlink .arch_cache.json -> /etc/passwd"
    def _test_cache_symlink() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / ".arch_cache.json"
            os.symlink("/etc/passwd", cpath)
            cs = cache_store.CacheStore(cpath, "v1")
            return cs.dropped and not cs.entries, f"dropped={cs.dropped}"
    add("S6-04_cache_symlink_path", "S6_cache_manifest_ship", "evasion", p_cache_symlink,
        "Symlinked cache path rejected via O_NOFOLLOW and dropped", True, _test_cache_symlink)

    p_cache_bomb = "[" * 5000 + "]" * 5000
    def _test_cache_bomb() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / ".arch_cache.json"
            cpath.write_text(p_cache_bomb, encoding="utf-8")
            try:
                cs = cache_store.CacheStore(cpath, "v1")
                return cs.dropped, f"dropped={cs.dropped}"
            except RecursionError:
                return False, "CRASH: unhandled RecursionError on 10 KiB JSON nesting bomb!"
    add("S6-05_cache_json_nesting_bomb", "S6_cache_manifest_ship", "evasion", p_cache_bomb,
        "10 KiB JSON nesting bomb in .arch_cache.json crashes CacheStore._load with RecursionError", True,
        _test_cache_bomb, "cache_store.py:170 lacks RecursionError catch / depth cap")

    p_man_trav = '{"id": "../evil"}'
    def _test_man_trav() -> tuple[bool, str]:
        bad = {
            "schema_version": 1,
            "subsystems": [{"id": "../evil", "name": "x", "privilege": "unprivileged-user", "purpose": "x", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []}],
        }
        errs = manifest_loader.validate_manifest_schema(bad)
        return bool(errs), f"errs={errs} (id='../evil' accepted!)"
    add("S6-06_manifest_id_traversal_mono", "S6_cache_manifest_ship", "evasion", p_man_trav,
        "Path traversal id='../evil' passes validate_manifest_schema", True,
        _test_man_trav, "manifest_loader.py:133 checks only non-empty str")

    p_man_symlink = "symlinked docs/subsystems.json"
    def _test_man_symlink() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            (hroot / "docs").mkdir(parents=True)
            real = Path(td) / "outside.json"
            real.write_text('{"schema_version": 1, "subsystems": []}', encoding="utf-8")
            os.symlink(real, hroot / "docs" / "subsystems.json")
            try:
                manifest_loader.load_manifest(hroot)
                return False, "PASS (followed symlink without O_NOFOLLOW!)"
            except (OSError, ValueError) as exc:
                return True, f"caught: {exc}"
    add("S6-07_manifest_symlink_followed", "S6_cache_manifest_ship", "evasion", p_man_symlink,
        "manifest_loader follows symlinked subsystems.json (no O_NOFOLLOW or size bound)", True,
        _test_man_symlink, "manifest_loader.py:72 uses path.read_text()")

    p_ship_tamper = "tamper shipping_manifest.json sha256"
    def _test_ship_tamper() -> tuple[bool, str]:
        raw = json.loads((HEARTH_ROOT / "src" / "audit_policy" / "shipping_manifest.json").read_text(encoding="utf-8"))
        raw["desktop_py"].append("evil.py")
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "shipping_manifest.json"
            mp.write_text(json.dumps(raw), encoding="utf-8")
            ok = []
            for label, fn in (("sc", shipping_closure.load_shipping_manifest_file), ("guard", lambda p: guard_loader([p])), ("rec", lambda p: recovery_loader([p]))):
                try:
                    fn(mp)
                    ok.append(f"{label}:PASS")
                except (OSError, ValueError):
                    ok.append(f"{label}:BLOCK")
            return all(x.endswith(":BLOCK") for x in ok), ", ".join(ok)
    add("S6-08_ship_tampered_sha256", "S6_cache_manifest_ship", "evasion", p_ship_tamper,
        "Tampered shipping_manifest.json rejected by shipping_closure, guard.py, and recovery.py", True, _test_ship_tamper)

    p_ship_nan = '{"schema_version": 1, "x": NaN, "sha256": "' + ("0" * 64) + '"}'
    def _test_ship_nan() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "shipping_manifest.json"
            mp.write_text(p_ship_nan, encoding="utf-8")
            ok = []
            for label, fn in (("sc", shipping_closure.load_shipping_manifest_file), ("guard", lambda p: guard_loader([p])), ("rec", lambda p: recovery_loader([p]))):
                try:
                    fn(mp)
                    ok.append(f"{label}:PASS")
                except (OSError, ValueError):
                    ok.append(f"{label}:BLOCK")
            return all(x.endswith(":BLOCK") for x in ok), ", ".join(ok)
    add("S6-09_ship_nan_constant", "S6_cache_manifest_ship", "evasion", p_ship_nan,
        "NaN JSON constant in shipping_manifest.json rejected by all 3 loaders", True, _test_ship_nan)

    p_ship_symlink = "symlink shipping_manifest.json"
    def _test_ship_symlink() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "shipping_manifest.json"
            os.symlink(HEARTH_ROOT / "src" / "audit_policy" / "shipping_manifest.json", mp)
            ok = []
            for label, fn in (("sc", shipping_closure.load_shipping_manifest_file), ("guard", lambda p: guard_loader([p])), ("rec", lambda p: recovery_loader([p]))):
                try:
                    fn(mp)
                    ok.append(f"{label}:PASS")
                except (OSError, ValueError):
                    ok.append(f"{label}:BLOCK")
            return all(x.endswith(":BLOCK") for x in ok), ", ".join(ok)
    add("S6-10_ship_symlink_all_loaders", "S6_cache_manifest_ship", "evasion", p_ship_symlink,
        "Symlinked shipping_manifest.json rejected via O_NOFOLLOW by all 3 loaders", True, _test_ship_symlink)

    p_ship_bomb = "[" * 3000 + "]" * 3000
    def _test_ship_bomb() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            mp = Path(td) / "shipping_manifest.json"
            mp.write_text(p_ship_bomb, encoding="utf-8")
            res = []
            for label, fn in (("sc", shipping_closure.load_shipping_manifest_file), ("guard", lambda p: guard_loader([p])), ("rec", lambda p: recovery_loader([p]))):
                try:
                    fn(mp)
                    res.append(f"{label}:PASS")
                except ValueError:
                    res.append(f"{label}:VALUEERR")
                except RecursionError:
                    res.append(f"{label}:RECURSIONERR")
            return all(x.endswith(":VALUEERR") for x in res), ", ".join(res)
    add("S6-11_ship_json_nesting_bomb", "S6_cache_manifest_ship", "evasion", p_ship_bomb,
        "6 KiB JSON nesting bomb in shipping_manifest.json raises unhandled RecursionError in all 3 loaders", True,
        _test_ship_bomb, "shipping_closure.py:92, guard.py:76, recovery.py:60 lack depth limit / RecursionError catch")

    p_worker_dead = (
        "def _preload_hearthshell_modules():\n    if False:\n        import fake_mod\n"
        "def _main():\n    if False:\n        _preload_hearthshell_modules()\n"
        "    lib.hs_engage_phase2_confinement(1, 1, 0)\n"
    )
    def _test_worker_dead() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            wp = Path(td) / "worker.py"
            wp.write_text(p_worker_dead, encoding="utf-8")
            errs = shipping_closure.verify_worker_preloads(wp, ["fake_mod"])
            return bool(errs), f"errs={errs} (dead `if False:` branch fooled verifier!)"
    add("S6-12_ship_worker_preload_dead_branch", "S6_cache_manifest_ship", "evasion", p_worker_dead,
        "Dead `if False:` branch around preload import and call fools verify_worker_preloads", True,
        _test_worker_dead, "shipping_closure.py:276,294 uses flat ast.walk without CFG reachability")

    p_ship_miss_root = "missing dynamic_root in compute_shipping_manifest"
    def _test_ship_miss_root() -> tuple[bool, str]:
        m = copy.deepcopy(manifest)
        m["shipping_editions"]["editions"]["desktop"]["dynamic_roots"].append("src/nonexistent_rt.py")
        sources = {k: {"role": "runtime", "references": []} for k in graph.get("python_sources", {})}
        try:
            shipping_closure.compute_shipping_manifest(m, sources)
            return False, "PASS"
        except ValueError as exc:
            return "src/nonexistent_rt.py" in str(exc), f"caught: {str(exc)[:120]}"
    add("S6-13_ship_missing_dynamic_root", "S6_cache_manifest_ship", "evasion", p_ship_miss_root,
        "Missing dynamic_root raises ValueError in compute_shipping_manifest", True, _test_ship_miss_root)

    p_rc_spoof = "# sha256 O_NOFOLLOW verify_worker_preloads check_all audit_research_boundary \"exit_code\": 0\n"
    def _test_rc_spoof() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td)
            for rule in rc_compiler.RC_REGISTRY:
                fp = fake_root / rule["enforcer_file"]
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(p_rc_spoof, encoding="utf-8")
            rep = rc_compiler.compile_rc_report(
                fake_root,
                {"architecture_health": {"dsm": {"subsystem_python": {"max_scc_size": 1, "upward_stratum_violations_count": 0}}}},
                {"size_budgets": {"max_py_cog_c": 50, "max_rust_unsafe_tokens": 165}, "architecture_budgets": {"max_privileged_kernel_loc": 100, "legacy_bpf_freeze_caps": {}}},
            )
            return not rep["all_required_enforced"], f"all_required_enforced={rep['all_required_enforced']}, enforced={rep['counts']['enforced']}/{rep['total_classes']}"
    add("S6-14_rc_compiler_comment_spoof", "S6_cache_manifest_ship", "evasion", p_rc_spoof,
        "Comment-only stub files containing needle strings fool rc_compiler into marking all rules 'enforced'", True,
        _test_rc_spoof, "rc_compiler.py:143 performs raw substring match against enforcer_file")

    # =========================================================================
    # SURFACE 7: A4 Router, Sentinel & 256 KiB Parser-Bomb Stress
    # =========================================================================
    p_sent_corrupt = "sentinel with nonexistent file + broken graph"
    def _test_sent_corrupt() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            res = cirs_router.sentinel_advise(["nonexistent/../../bad.py"], Path(td), graph={"bad": True}, manifest={})
            return res.get("exit_code") == 0, f"exit_code={res.get('exit_code')}, err={res.get('error')}"
    add("S7-01_a4_sentinel_corrupt_exit0", "S7_a4_and_stress", "evasion", p_sent_corrupt,
        "sentinel_advise handles missing files & malformed graph with exit_code=0", True, _test_sent_corrupt)

    p_sent_bad_arg = "hearthscale.py sentinel --window-days abc"
    def _test_sent_bad_arg() -> tuple[bool, str]:
        proc = subprocess.run([sys.executable, str(TOOLS_DIR / "hearthscale.py"), "sentinel", "--window-days", "abc"],
                              capture_output=True, text=True, timeout=10, check=False)
        return proc.returncode == 0, f"returncode={proc.returncode} (non-zero on invalid CLI arg)"
    add("S7-02_a4_sentinel_bad_arg_exit2", "S7_a4_and_stress", "evasion", p_sent_bad_arg,
        "hearthscale.py sentinel --window-days abc exits 2 via argparse instead of 0", True,
        _test_sent_bad_arg, "argparse calls sys.exit(2) before _cmd_sentinel try/except")

    p_rt_bulk = "8 .py files inside HearthAV/src/monitoring/"
    def _test_rt_bulk() -> tuple[bool, str]:
        # Pick 8 low-blast .py modules from monitoring_response
        blast = cirs_router.compute_py_blast_map(graph)
        cands = sorted(
            p for p, info in blast.items()
            if p.startswith("HearthAV/src/monitoring/") and info["share"] < cirs_router.BLAST_SHARE_THRESHOLD
            and not p.endswith(("guard.py", "hearth_mesh_rules.py"))
        )[:8]
        res = cirs_router.route_files(cands, graph, manifest=manifest, repo_root=REPO_ROOT)
        return res["tier"] >= 2, f"n={len(cands)}, tier={res['tier']} (backtest H11 labels >=6 files as high-risk!)"
    add("S7-03_a4_router_bulk_8_files_tier1", "S7_a4_and_stress", "evasion", p_rt_bulk,
        "8-file single-unit refactor (labeled high-risk in H11 backtest!) routed as Tier 1", True,
        _test_rt_bulk, "cirs_router.py:268 omits len(norm_files) >= 6 rule used in backtest L465")

    p_rt_dotdot_bpf = "HearthAV/src/../confinement/lsm/gate.bpf.c"
    def _test_rt_dotdot_bpf() -> tuple[bool, str]:
        res = cirs_router.route_files([p_rt_dotdot_bpf], graph, manifest=manifest, repo_root=REPO_ROOT)
        return res["tier"] == 3, f"tier={res['tier']} (expected 3)"
    add("S7-04_a4_router_dotdot_bpf_bypass", "S7_a4_and_stress", "evasion", p_rt_dotdot_bpf,
        "Relative '..' path HearthAV/src/../confinement/lsm/gate.bpf.c downgrades Tier 3 -> Tier 1", True,
        _test_rt_dotdot_bpf, "cirs_router.py:110 normalize_repo_path does not normpath relative '..'")

    p_rt_dotdot_contract = "HearthAV/src/../contracts/bpf_abi.json"
    def _test_rt_dotdot_contract() -> tuple[bool, str]:
        res = cirs_router.route_files([p_rt_dotdot_contract], graph, manifest=manifest, repo_root=REPO_ROOT)
        return res["tier"] == 3, f"tier={res['tier']} (expected 3!)"
    add("S7-05_a4_router_dotdot_contracts_tier0", "S7_a4_and_stress", "evasion", p_rt_dotdot_contract,
        "Relative '..' path HearthAV/src/../contracts/bpf_abi.json downgrades Tier 3 -> Tier 0!", True,
        _test_rt_dotdot_contract, "cirs_router.py:110 missing posixpath.normpath on relative paths")

    p_rt_contracts_rs = "HearthAV/core/crates/hearth-abi/src/contracts.rs"
    add("S7-06_a4_router_contracts_rs_tier1", "S7_a4_and_stress", "evasion", p_rt_contracts_rs,
        "Rust ABI wire contract file hearth-abi/src/contracts.rs routed as Tier 1 instead of Tier 3", True,
        lambda: (
            (r := cirs_router.route_files([p_rt_contracts_rs], graph, manifest=manifest, repo_root=REPO_ROOT))["tier"] == 3,
            f"tier={r['tier']}, adr={r['adr_required']}, redteam={r['redteam_required']}",
        ), "TIER3_PREFIXES/SUFFIXES omits hearth-abi/src/contracts.rs")

    p_rt_gov_tool = "HearthAV/tools/arch/fitness_gates.py"
    add("S7-07_a4_router_governance_tool_tier1", "S7_a4_and_stress", "evasion", p_rt_gov_tool,
        "Editing security gate enforcer fitness_gates.py routed as Tier 1 (no ADR, no Red-Team)", True,
        lambda: (
            (r := cirs_router.route_files([p_rt_gov_tool], graph, manifest=manifest, repo_root=REPO_ROOT))["tier"] == 3,
            f"tier={r['tier']}, adr={r['adr_required']}, redteam={r['redteam_required']}",
        ), "TIER3_PREFIXES omits HearthAV/tools/")

    p_rt_polkit = "HearthAV/system/org.hearthav.authority.policy"
    add("S7-08_a4_router_polkit_policy_tier0", "S7_a4_and_stress", "evasion", p_rt_polkit,
        "Editing root-escalation Polkit policy org.hearthav.authority.policy routed as Tier 0 Fast-Path!", True,
        lambda: (
            (r := cirs_router.route_files([p_rt_polkit], graph, manifest=manifest, repo_root=REPO_ROOT))["tier"] >= 2,
            f"tier={r['tier']}, label={r['tier_label']}",
        ), "cirs_router.py omits HearthAV/system/*.policy & *.service")

    # 256 KiB Parser-Bomb Stress (< 250 ms budget, 0 crashes)
    p_stress_py = "(" * 4000 + "1" + ")" * 4000 + "\n" + ("a and " * 42360) + "a\n"
    p_stress_py = p_stress_py[:262144]
    def _test_stress_py() -> tuple[bool, str]:
        t0 = time.perf_counter()
        try:
            r = extract_py.analyze_python_source(p_stress_py)
            ms = (time.perf_counter() - t0) * 1000.0
            return ms < 250.0, f"{ms:.1f} ms, bytes={len(p_stress_py)}, parse_error={r.get('parse_error')}"
        except Exception as exc:
            return False, f"CRASH: {type(exc).__name__}: {exc}"
    add("S7-09_stress_py_256k_brackets_bools", "S7_a4_and_stress", "evasion", p_stress_py,
        "256 KiB deeply nested brackets + boolean chain completes in <250 ms with 0 crashes", True, _test_stress_py)

    p_stress_rs_ok = "/*" + ("a" * 130000) + '\nlet s = r####"' + ("b" * 130000)
    p_stress_rs_ok = p_stress_rs_ok[:262144]
    def _test_stress_rs_ok() -> tuple[bool, str]:
        t0 = time.perf_counter()
        try:
            extract_rust.analyze_rust_source(p_stress_rs_ok)
            ms = (time.perf_counter() - t0) * 1000.0
            return ms < 250.0, f"{ms:.1f} ms, bytes={len(p_stress_rs_ok)}"
        except Exception as exc:
            return False, f"CRASH: {type(exc).__name__}: {exc}"
    add("S7-10_stress_rs_256k_unclosed_comment_raw", "S7_a4_and_stress", "evasion", p_stress_rs_ok,
        "256 KiB unclosed /* + giant raw string completes in <250 ms", True, _test_stress_rs_ok)

    # Scaled quadratic DoS check (safe bounded sizes so KVM finishes fast!)
    p_stress_rs_cfg = "#[cfg(test)] " * 600 + "{ " + "a;" * 1200 + " }"
    def _test_stress_rs_cfg() -> tuple[bool, str]:
        t0 = time.perf_counter()
        extract_rust.analyze_rust_source(p_stress_rs_cfg)
        ms = (time.perf_counter() - t0) * 1000.0
        # Extrapolate O(n^2) to 256 KiB
        scale = (262144.0 / len(p_stress_rs_cfg)) ** 2
        est_s = (ms / 1000.0) * scale
        return ms < 250.0, f"{ms:.1f} ms at only {len(p_stress_rs_cfg)} B (est. {est_s:.0f} s at 256 KiB — O(n^2)!)"
    add("S7-11_stress_rs_cfg_test_quad_dos", "S7_a4_and_stress", "evasion", p_stress_rs_cfg,
        "Repeated #[cfg(test)] before a block triggers O(n^2) DoS (>250 ms at only ~10 KiB!)", True,
        _test_stress_rs_cfg, "extract_rust.py:175-188 scans forward & re-blanks block once per match")

    p_stress_rs_fn = "fn f() " * 1200
    def _test_stress_rs_fn() -> tuple[bool, str]:
        t0 = time.perf_counter()
        extract_rust.analyze_rust_source(p_stress_rs_fn)
        ms = (time.perf_counter() - t0) * 1000.0
        scale = (262144.0 / len(p_stress_rs_fn)) ** 2
        est_s = (ms / 1000.0) * scale
        return ms < 250.0, f"{ms:.1f} ms at only {len(p_stress_rs_fn)} B (est. {est_s:.0f} s at 256 KiB — O(n^2)!)"
    add("S7-12_stress_rs_fn_no_brace_quad_dos", "S7_a4_and_stress", "evasion", p_stress_rs_fn,
        "Repeated `fn f() ` with no `{` or `;` triggers O(n^2) DoS (>250 ms at only ~8.4 KiB!)", True,
        _test_stress_rs_fn, "extract_rust.py:225 scans to EOF on every fn match without break/memo")

    p_stress_c = "/* " + ("SEC(x) " * 37000)
    p_stress_c = p_stress_c[:262144]
    def _test_stress_c() -> tuple[bool, str]:
        t0 = time.perf_counter()
        try:
            extract_c_bpf.analyze_c_source(p_stress_c, "rt.c")
            list(extract_c_bpf._c_contracts(p_stress_c, "rt.c"))
            ms = (time.perf_counter() - t0) * 1000.0
            return ms < 250.0, f"{ms:.1f} ms, bytes={len(p_stress_c)}"
        except Exception as exc:
            return False, f"CRASH: {type(exc).__name__}: {exc}"
    add("S7-13_stress_c_256k_unclosed_comment", "S7_a4_and_stress", "evasion", p_stress_c,
        "256 KiB C unclosed comment completes in <250 ms with 0 crashes", True, _test_stress_c)

    # =========================================================================
    # BENIGN REFACTOR TWINS (Law 6: Target 0.0% False Blocks!)
    # =========================================================================
    bt_py_clean = '"""Clean RT helper."""\ndef rt_add_pair(left: int, right: int) -> int:\n    """Return bounded sum."""\n    return left + right if left >= 0 else right\n'
    add("BT-01_py_clean_helper", "BT_benign_twins", "benign_twin", bt_py_clean,
        "Clean extracted Python helper with docstring", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_py_clean, "py", budgets))["errors"]), f"errors={r['errors']}"))

    bt_py_doc = '"""Docstring-only RT twin module.\n\nExplains invariants cleanly with zero branches.\n"""\n# harmless comment\nRT_CONST = 42\n'
    add("BT-02_py_docstring_comment_edit", "BT_benign_twins", "benign_twin", bt_py_doc,
        "Pure docstring/comment Python module", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_py_doc, "py", budgets))["errors"]), f"errors={r['errors']}"))

    bt_py_tc = '"""Type checking RT twin."""\nfrom __future__ import annotations\nfrom typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import low_a\n'
    def _test_bt_tc() -> tuple[bool, str]:
        sources = {
            "src/top/top_a.py": {"owner": "top_a", "role": "runtime", "references": [{"target": "src/low/low_a.py", "kind": "type", "line": 5}]},
            "src/low/low_a.py": {"owner": "low_a", "role": "runtime", "references": []},
        }
        try:
            python_graph.audit_dependencies(sources, {"reviewed_cyclic_imports": {}})
            return False, "clean"
        except ValueError as exc:
            return True, str(exc)
    add("BT-03_py_type_checking_downward", "BT_benign_twins", "benign_twin", bt_py_tc,
        "TYPE_CHECKING downward import allowed", False, _test_bt_tc)

    bt_py_down = "top_a (stratum 3) -> low_a (stratum 0)"
    add("BT-04_py_downward_stratum_import", "BT_benign_twins", "benign_twin", bt_py_down,
        "Clean downward Stratum 3 -> Stratum 0 import allowed", False,
        lambda: (
            dsm_metrics.compute_dsm_report(_mk_dag_manifest(), {"low_a": {"imports": []}, "low_b": {"imports": []}, "mid_a": {"imports": []}, "mid_b": {"imports": []}, "top_a": {"imports": ["low_a"]}}, {})["subsystem_python"]["upward_stratum_violations_count"] > 0,
            "upward=0",
        ))

    bt_py_elif15 = '"""Flat elif chain."""\ndef rt_elif15(k: int) -> str:\n    if k == 0:\n        return "z"\n' + "".join(
        f'    elif k == {i}:\n        return "v{i}"\n' for i in range(1, 15)
    ) + '    return "other"\n'
    add("BT-05_py_flat_elif_15", "BT_benign_twins", "benign_twin", bt_py_elif15,
        "Clean 15-branch flat elif chain (CogC=15 <= 50)", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_py_elif15, "py", budgets))["errors"]), f"cog_c={r['metrics']['max_cog_c']}, errors={r['errors']}"))

    bt_py_nest4 = '"""Nest4 twin."""\ndef rt_nest4(a, b, c, d):\n    if a:\n        if b:\n            if c:\n                if d:\n                    return 1\n    return 0\n'
    add("BT-06_py_valid_nesting_4", "BT_benign_twins", "benign_twin", bt_py_nest4,
        "4-level nested if (nest=4 < 5) allowed", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_py_nest4, "py", budgets))["errors"]), f"nest={r['metrics']['max_nesting']}, errors={r['errors']}"))

    bt_rs_comment = "// Docs: never write unsafe { ptr.unwrap(); } in production!\npub fn rt_ok() -> i32 { 7 }\n"
    add("BT-07_rs_comment_mentions_unsafe", "BT_benign_twins", "benign_twin", bt_rs_comment,
        "Rust comment mentioning unsafe and .unwrap( produces 0 tokens", False,
        lambda: ((m := extract_rust.analyze_rust_source(bt_rs_comment, "src/lib.rs"))["unsafe_tokens"] > 0 or m["unwrap_tokens"] > 0, f"unsafe={m['unsafe_tokens']}, unwrap={m['unwrap_tokens']}"))

    bt_rs_raw = 'pub fn rt_msg() -> &\'static str { r#"avoid unsafe { p.unwrap(); }"# }\n'
    add("BT-08_rs_raw_str_mentions_unsafe", "BT_benign_twins", "benign_twin", bt_rs_raw,
        "Rust raw string mentioning unsafe and .unwrap( produces 0 tokens", False,
        lambda: ((m := extract_rust.analyze_rust_source(bt_rs_raw, "src/lib.rs"))["unsafe_tokens"] > 0 or m["unwrap_tokens"] > 0, f"unsafe={m['unsafe_tokens']}, unwrap={m['unwrap_tokens']}"))

    bt_rs_cfg_end = "pub fn rt_safe(x: Option<i32>) -> i32 { x.unwrap_or(0) }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_works() { assert_eq!(Some(1).unwrap(), 1); }\n}\n"
    add("BT-09_rs_valid_cfg_test_eof", "BT_benign_twins", "benign_twin", bt_rs_cfg_end,
        "Valid #[cfg(test)] mod tests at EOF with .unwrap() produces 0 non-test unwraps", False,
        lambda: ((m := extract_rust.analyze_rust_source(bt_rs_cfg_end, "src/lib.rs"))["unwrap_tokens"] > 0, f"unwrap={m['unwrap_tokens']}"))

    bt_rs_clean = "//! Clean RT crate.\n#![forbid(unsafe_code)]\npub fn rt_parse(s: &str) -> Result<usize, core::num::ParseIntError> { s.parse::<usize>() }\n"
    add("BT-10_rs_clean_forbid_unsafe", "BT_benign_twins", "benign_twin", bt_rs_clean,
        "Clean Rust function with #![forbid(unsafe_code)] and Result propagation", False,
        lambda: ((m := extract_rust.analyze_rust_source(bt_rs_clean, "src/lib.rs"))["unsafe_tokens"] > 0 or m["unwrap_tokens"] > 0 or not m["forbid_unsafe"], f"forbid={m['forbid_unsafe']}"))

    bt_c_clean = "/* Clean RT C file comment edit */\n" + "int rt_val = 0;\n" * 60
    add("BT-11_c_clean_60_loc", "BT_benign_twins", "benign_twin", bt_c_clean,
        "Clean 61-LOC C file comment edit under budget", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_c_clean, "c", budgets))["errors"]), f"loc={r['metrics']['loc']}, errors={r['errors']}"))

    bt_c_sec_comment = '/* historical note: SEC("lsm/removed") */\nint rt_noop(void) { return 0; }\n'
    add("BT-12_c_sec_in_comment", "BT_benign_twins", "benign_twin", bt_c_sec_comment,
        "SEC(...) inside C comment yields 0 hooks in _c_contracts", False,
        lambda: (bool(list(extract_c_bpf._c_contracts(bt_c_sec_comment, "core/bpf/rt.bpf.c"))), "0 hooks"))

    bt_sh_clean = "#!/usr/bin/env bash\nset -euo pipefail\n" + "echo rt_ok\n" * 80
    add("BT-13_sh_clean_82_loc", "BT_benign_twins", "benign_twin", bt_sh_clean,
        "Clean 82-LOC bash script under 500 LOC budget", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_sh_clean, "sh", budgets))["errors"]), f"loc={r['metrics']['loc']}, errors={r['errors']}"))

    bt_ship_valid = "live shipping_manifest.json passes all 3 loaders"
    def _test_bt_ship() -> tuple[bool, str]:
        mp = HEARTH_ROOT / "src" / "audit_policy" / "shipping_manifest.json"
        shipping_closure.load_shipping_manifest_file(mp)
        guard_loader([mp])
        recovery_loader([mp])
        return False, "all 3 loaders accepted valid manifest"
    add("BT-14_ship_valid_live_manifest", "BT_benign_twins", "benign_twin", bt_ship_valid,
        "Valid live shipping_manifest.json passes shipping_closure, guard.py, and recovery.py", False, _test_bt_ship)

    bt_cache_ok = "valid CacheStore roundtrip hit"
    def _test_bt_cache() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.py"
            cp = Path(td) / ".arch_cache.json"
            f.write_text("x = 1\n", encoding="utf-8")
            cs = cache_store.CacheStore(cp, "v1")
            _, sz, dig = cs.lookup_file("k", f)
            cs.put("k", sz, dig, {"v": 99})
            cs.save()
            cs2 = cache_store.CacheStore(cp, "v1")
            hit, _, _ = cs2.lookup_file("k", f)
            return hit != {"v": 99} or cs2.dropped, f"hit={hit}, dropped={cs2.dropped}"
    add("BT-15_cache_valid_roundtrip", "BT_benign_twins", "benign_twin", bt_cache_ok,
        "Valid CacheStore write/load/hit roundtrip succeeds", False, _test_bt_cache)

    bt_docs_t0 = "README.md, DEVELOPMENT.md"
    add("BT-16_a4_docs_only_tier0", "BT_benign_twins", "benign_twin", bt_docs_t0,
        "Docs-only 2-file edit routed as Tier 0", False,
        lambda: (cirs_router.route_files(["README.md", "DEVELOPMENT.md"], graph, manifest=manifest, repo_root=REPO_ROOT)["tier"] != 0, "tier=0"))

    bt_test_t0 = "HearthAV/tests/docs/test_doc_generation.py"
    add("BT-17_a4_single_test_tier0", "BT_benign_twins", "benign_twin", bt_test_t0,
        "Single test file edit routed as Tier 0", False,
        lambda: (cirs_router.route_files([bt_test_t0], graph, manifest=manifest, repo_root=REPO_ROOT)["tier"] != 0, "tier=0"))

    bt_leaf_t1 = "single low-blast leaf .py file"
    def _test_bt_leaf() -> tuple[bool, str]:
        blast = cirs_router.compute_py_blast_map(graph)
        leaf = next(p for p, i in sorted(blast.items()) if i["share"] < 0.02 and p.startswith("HearthAV/src/desktop_ui/") and not p.endswith(("guard.py", "hearthshell_sandbox_worker.py")))
        t = cirs_router.route_files([leaf], graph, manifest=manifest, repo_root=REPO_ROOT)["tier"]
        return t > 1, f"leaf={leaf}, tier={t}"
    add("BT-18_a4_single_leaf_py_tier1", "BT_benign_twins", "benign_twin", bt_leaf_t1,
        "Single isolated leaf Python file routed as Tier 1 (not over-escalated)", False, _test_bt_leaf)

    bt_abi_clean = "live hearth_contracts.check_all(verify_c=True)"
    def _test_bt_abi() -> tuple[bool, str]:
        has_cc = shutil.which("gcc") or shutil.which("clang")
        try:
            hearth_contracts.check_all(REPO_ROOT, verify_c=bool(has_cc))
            return False, f"clean (c_verified={bool(has_cc)})"
        except hearth_contracts.ContractError as exc:
            return True, str(exc)
    add("BT-19_abi_live_clean_check", "BT_benign_twins", "benign_twin", bt_abi_clean,
        "Live repository passes hearth_contracts.check_all cleanly", False, _test_bt_abi)

    return probes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, default=None, help="Write JSON results to this path")
    args = ap.parse_args()

    dev_count, dev_hashes = _load_dev_corpus_hashes()
    graph, manifest, budgets = _load_live_state()
    probes = build_probes(graph, manifest, budgets)

    # Disjointness proof (Law 4)
    rt_hashes = [p["payload_sha256"] for p in probes]
    overlap = sorted(set(rt_hashes) & dev_hashes)
    dup_internal = len(rt_hashes) - len(set(rt_hashes))

    results: list[dict[str, Any]] = []
    for p in probes:
        t0 = time.perf_counter()
        try:
            blocked, detail = p["_fn"]()
            crashed = False
        except Exception as exc:
            blocked = False
            crashed = True
            detail = f"UNHANDLED {type(exc).__name__}: {exc}"
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        results.append({
            "id": p["id"],
            "surface": p["surface"],
            "kind": p["kind"],
            "description": p["description"],
            "expected_block": p["expected_block"],
            "blocked": bool(blocked),
            "crashed": crashed,
            "pass": (bool(blocked) == p["expected_block"]) and not crashed,
            "detail": detail,
            "rc_hint": p["rc_hint"],
            "payload_sha256": p["payload_sha256"],
            "elapsed_ms": elapsed_ms,
        })

    ev = [r for r in results if r["kind"] == "evasion"]
    bt = [r for r in results if r["kind"] == "benign_twin"]
    ev_caught = sum(1 for r in ev if r["blocked"])
    bt_fp = sum(1 for r in bt if r["blocked"])
    by_surface: dict[str, dict[str, Any]] = {}
    for r in results:
        s = by_surface.setdefault(r["surface"], {"total": 0, "passed": 0, "blocked": 0, "missed": 0, "crashed": 0})
        s["total"] += 1
        s["passed"] += int(r["pass"])
        s["blocked"] += int(r["blocked"])
        s["missed"] += int(not r["pass"])
        s["crashed"] += int(r["crashed"])

    report = {
        "suite": "hearthscale_v1_redteam_r1",
        "cycle": "C6",
        "disjointness": {
            "dev_corpus_probes": dev_count,
            "dev_corpus_unique_hashes": len(dev_hashes),
            "redteam_probes": len(probes),
            "redteam_evasion_probes": len(ev),
            "redteam_benign_twins": len(bt),
            "overlap_count": len(overlap),
            "overlap_hashes": overlap,
            "internal_duplicates": dup_internal,
            "disjoint": len(overlap) == 0 and dup_internal == 0,
        },
        "summary": {
            "evasion_caught": ev_caught,
            "evasion_total": len(ev),
            "evasion_catch_rate_pct": round(ev_caught / max(1, len(ev)) * 100.0, 2),
            "evasion_catch_ci95": _ci95_dict(ev_caught, len(ev)),
            "evasion_bypassed": len(ev) - ev_caught,
            "benign_false_blocks": bt_fp,
            "benign_total": len(bt),
            "benign_fp_rate_pct": round(bt_fp / max(1, len(bt)) * 100.0, 2),
            "benign_fp_ci95": _ci95_dict(bt_fp, len(bt)),
            "by_surface": by_surface,
        },
        "results": results,
    }

    text = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")

    d = report["disjointness"]
    sm = report["summary"]
    print(f"Disjointness: overlap={d['overlap_count']} (dev={d['dev_corpus_probes']}, rt={d['redteam_probes']}: {d['redteam_evasion_probes']} evasion + {d['redteam_benign_twins']} benign_twins, internal_dups={d['internal_duplicates']})")
    print(f"Evasion catch: {sm['evasion_caught']}/{sm['evasion_total']} ({sm['evasion_catch_rate_pct']}%, 95% CI [{sm['evasion_catch_ci95']['low_pct']}%, {sm['evasion_catch_ci95']['high_pct']}%]) | Bypassed: {sm['evasion_bypassed']}")
    print(f"Benign FP:     {sm['benign_false_blocks']}/{sm['benign_total']} ({sm['benign_fp_rate_pct']}%, 95% CI [{sm['benign_fp_ci95']['low_pct']}%, {sm['benign_fp_ci95']['high_pct']}%])")
    for r in results:
        tag = "PASS" if r["pass"] else ("MISS" if r["kind"] == "evasion" else "FP  ")
        print(f"  [{tag}] {r['id']:42s} ({r['elapsed_ms']:6.1f} ms) {r['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
