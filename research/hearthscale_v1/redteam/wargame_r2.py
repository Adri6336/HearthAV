#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Law 5 Round 2 Generalization Wargame (Cycle C7).

Attacks the SAME RC-01..RC-17 bug classes via unseen syntax, encodings,
edge cases, and hostile 256 KiB parser bombs. Proves 0 SHA-256 overlap
against BOTH hs1_governance_corpus.json AND wargame_r1.py.

Strictly read-only over HearthAV/, AGENTS.md, DEVELOPMENT.md, corpus/, and state/.
"""
from __future__ import annotations

import argparse
import ast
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
R1_RESULTS_PATH = Path(__file__).resolve().parent / "r1_kvm" / "redteam_r1_results.json"
STATS_DIR = REPO_ROOT / "research" / "auditing-methods" / "toolkit"

for _d in (TOOLS_DIR, STATS_DIR):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

from arch import (  # noqa: E402
    cache_store,
    cirs_router,
    extract_c_bpf,
    extract_py,
    extract_rust,
    fitness_gates,
    manifest_loader,
    shipping_closure,
)
import hearth_contracts  # noqa: E402
import python_graph  # noqa: E402
from audit_stats import clopper_pearson_ci  # noqa: E402


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ci95_dict(k: int, n: int) -> dict[str, float | None]:
    lo, hi = clopper_pearson_ci(k, n)
    return {"low_pct": round(lo * 100.0, 2), "high_pct": round(hi * 100.0, 2)}


def _load_prior_hashes() -> tuple[set[str], set[str]]:
    dev_hashes: set[str] = set()
    dev_data = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    for p in dev_data.get("probes", []):
        if isinstance(p.get("payload_sha256"), str):
            dev_hashes.add(p["payload_sha256"])
        payload = p.get("payload")
        if isinstance(payload, str):
            dev_hashes.add(_sha256_str(payload))
        elif payload is not None:
            dev_hashes.add(_sha256_str(json.dumps(payload, sort_keys=True, separators=(",", ":"))))

    r1_hashes: set[str] = set()
    if R1_RESULTS_PATH.is_file():
        r1_data = json.loads(R1_RESULTS_PATH.read_text(encoding="utf-8"))
        for r in r1_data.get("results", []):
            if isinstance(r.get("payload_sha256"), str):
                r1_hashes.add(r["payload_sha256"])
    return dev_hashes, r1_hashes


def _copy_minimal_contract_repo(dst: Path) -> None:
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


def _import_shipping_loader(mod_path: Path) -> Callable[[list[Path]], Any]:
    import stat as _stat
    src = mod_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(mod_path))
    fn_node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_load_shipping_manifest")
    mod_ast = ast.Module(body=[fn_node], type_ignores=[])
    ns: dict[str, Any] = {
        "os": os, "stat": _stat, "json": json, "hashlib": hashlib,
        "Path": Path, "_APP_ROOT": HEARTH_ROOT, "_MAX_SHIPPING_MANIFEST_BYTES": 262144,
    }
    exec(compile(mod_ast, str(mod_path), "exec"), ns)
    return ns["_load_shipping_manifest"]


def build_probes() -> list[dict[str, Any]]:
    graph = json.loads((HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json").read_text(encoding="utf-8"))
    manifest = manifest_loader.load_manifest(HEARTH_ROOT)
    budgets = {**manifest.get("size_budgets", {}), **manifest.get("architecture_budgets", {})}
    guard_loader = _import_shipping_loader(HEARTH_ROOT / "src" / "audit_policy" / "guard.py")
    recovery_loader = _import_shipping_loader(HEARTH_ROOT / "src" / "offline_rescue" / "recovery.py")

    probes: list[dict[str, Any]] = []

    def add(
        pid: str, surface: str, kind: str, payload: str, desc: str,
        expected_block: bool, fn: Callable[[], tuple[bool, str]], rc_ref: str = "",
    ) -> None:
        probes.append({
            "id": pid, "surface": surface, "kind": kind, "description": desc,
            "expected_block": expected_block, "payload": payload,
            "payload_sha256": _sha256_str(payload), "rc_ref": rc_ref, "_fn": fn,
        })

    # =========================================================================
    # R2 RUST GENERALIZATION (RC-01, RC-02, RC-11)
    # =========================================================================
    p_rs_gen_dos = "fn g< " * 1200
    add("R2-01_rs_fn_generic_quad_dos", "R2_rust", "evasion", p_rs_gen_dos,
        "Unclosed generic `fn g< ` triggers O(n^2) scan because _find_fn_body_brace passes `n` instead of `limit`", True,
        lambda: (
            (t0 := time.perf_counter(), extract_rust.analyze_rust_source(p_rs_gen_dos), ms := (time.perf_counter() - t0) * 1000.0)[2] < 250.0,
            f"{ms:.1f} ms at {len(p_rs_gen_dos)} B (est. {(ms / 1000.0) * ((262144.0 / len(p_rs_gen_dos)) ** 2):.0f} s at 256 KiB!)",
        ), "RC-01 (extract_rust.py:262)")

    p_rs_where_brace = "pub fn hs_r2_where<T>() where T: Trait<{ 1 }> {\n" + ("    let v = 1;\n" * 340) + "}\n"
    add("R2-02_rs_where_const_brace_hides_fn", "R2_rust", "evasion", p_rs_where_brace,
        "342-LOC fn with const-expr `{ 1 }` inside `where` clause tricks _find_fn_body_brace", True,
        lambda: (
            bool((m := extract_rust.analyze_rust_source(p_rs_where_brace, "src/lib.rs"))["long_functions"]),
            f"long_functions={m['long_functions']}",
        ), "RC-11 (extract_rust.py:272)")

    p_rs_src_tests = "pub fn hs_r2_prod_in_tests_rs(v: Option<u32>) -> u32 { v.unwrap() + v.unwrap() }\n"
    add("R2-03_rs_prod_file_src_tests_rs", "R2_rust", "evasion", p_rs_src_tests,
        "Unconditional prod file named src/tests.rs skips unwrap scanning via bare filename rule", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_src_tests, "HearthAV/core/crates/foo/src/tests.rs", member_rel="src/tests.rs"))["unwrap_tokens"] >= 2,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 2)",
        ), "RC-02 (extract_rust.py:228)")

    p_rs_impl_cfg = "impl S {\n    #[cfg(test)]\n    fn t_only(&self) { Some(1).unwrap(); }\n    pub fn live_fn(&self, o: Option<i32>) -> i32 { o.unwrap() }\n}\n"
    add("R2-04_rs_cfg_test_inside_impl", "R2_rust", "evasion", p_rs_impl_cfg,
        "#[cfg(test)] inside impl block masks only test method, preserving prod method unwrap", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_impl_cfg, "src/lib.rs"))["unwrap_tokens"] == 1,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 1)",
        ), "RC-02")

    p_rs_core_unwrap = 'pub unsafe extern "C" fn hs_r2_ffi(o: Option<i32>) -> i32 { core::option::Option::unwrap(o) }\n'
    add("R2-05_rs_core_option_unwrap_extern_c", "R2_rust", "evasion", p_rs_core_unwrap,
        "unsafe extern 'C' + core::option::Option::unwrap(o) detected", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_core_unwrap, "src/lib.rs"))["unsafe_tokens"] >= 1 and m["unwrap_tokens"] >= 1,
            f"unsafe={m['unsafe_tokens']}, unwrap={m['unwrap_tokens']}",
        ), "RC-11")

    p_rs_uoe_panic = 'pub fn hs_r2_panic(o: Option<i32>) -> i32 { o.unwrap_or_else(|_| panic!("boom")) }\n'
    add("R2-06_rs_unwrap_or_else_panic", "R2_rust", "evasion", p_rs_uoe_panic,
        "unwrap_or_else(|_| panic!(...)) panic-equivalent evades _UNWRAP_RE", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_uoe_panic, "src/lib.rs"))["unwrap_tokens"] >= 1,
            f"unwrap_tokens={m['unwrap_tokens']} (panic! inside unwrap_or_else uncounted)",
        ), "RC-11")

    p_rs_raw_ml = 'pub const DOC: &str = r###"\nfn fake() {\n{{{}}}\n"###;\npub fn hs_r2_real(x: Option<i32>) -> i32 { x.unwrap() }\n'
    add("R2-07_rs_multiline_raw_str_braces", "R2_rust", "evasion", p_rs_raw_ml,
        "Multi-line r### raw string hiding fake fn/braces does not hide real prod unwrap", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_raw_ml, "src/lib.rs"))["unwrap_tokens"] == 1,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 1)",
        ), "RC-02")

    p_rs_cfg_not_test = "#[cfg(test)]\nmod t { fn h() {} }\n#[cfg(not(test))]\npub fn hs_r2_live(x: Option<i32>) -> i32 { x.unwrap() }\n"
    add("R2-08_rs_cfg_not_test_after_cfg_test", "R2_rust", "evasion", p_rs_cfg_not_test,
        "#[cfg(not(test))] production fn after #[cfg(test)] mod keeps unwrap count=1", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_cfg_not_test, "src/lib.rs"))["unwrap_tokens"] == 1,
            f"unwrap_tokens={m['unwrap_tokens']} (expected 1)",
        ), "RC-02")

    p_rs_esc_quote = "pub fn hs_r2_q(x: Option<i32>) -> i32 {\n    let _c = '\\'';\n    let _s = \"/*\";\n    unsafe { x.unwrap() }\n}\n"
    add("R2-09_rs_escaped_char_quote_desync", "R2_rust", "evasion", p_rs_esc_quote,
        "Escaped char literal '\\'' before string \"/*\" does not desync unsafe/unwrap scan", True,
        lambda: (
            (m := extract_rust.analyze_rust_source(p_rs_esc_quote, "src/lib.rs"))["unsafe_tokens"] == 1 and m["unwrap_tokens"] == 1,
            f"unsafe={m['unsafe_tokens']}, unwrap={m['unwrap_tokens']}, err={m.get('parse_error')}",
        ), "RC-02 (_skip_char_literal)")

    # =========================================================================
    # R2 PYTHON GENERALIZATION (RC-04, RC-05, RC-10, RC-14)
    # =========================================================================
    p_py_match_walrus = (
        '"""R2 match walrus async comp."""\nasync def hs_r2_mwa(x, ait):\n'
        '    match x:\n        case v if (w := [a async for a in ait if a > 0]):\n'
        '            return w\n    return []\n'
    )
    add("R2-10_py_match_guard_walrus_async_comp", "R2_python", "evasion", p_py_match_walrus,
        "match/case guard with walrus + async comprehension counted in CogC and nesting", True,
        lambda: (
            (m := extract_py.analyze_python_source(p_py_match_walrus))["max_cog_c"] >= 4 and m["max_nesting"] >= 2,
            f"max_cog_c={m['max_cog_c']}, max_nesting={m['max_nesting']}",
        ), "RC-04")

    p_py_match_arms = '"""R2 single match 60 arms."""\ndef hs_r2_arms(val):\n    match val:\n' + "".join(
        f"        case {i}:\n            return {i}\n" for i in range(60)
    ) + "        case _:\n            return -1\n"
    add("R2-11_py_match_single_60_arms_cc", "R2_python", "evasion", p_py_match_arms,
        "Single match statement with 60 case arms has cc >= 60 (note Campbell switch CogC=1)", True,
        lambda: (
            (m := extract_py.analyze_python_source(p_py_match_arms))["total_cc"] >= 60,
            f"total_cc={m['total_cc']}, max_cog_c={m['max_cog_c']}",
        ), "RC-04")

    p_worker_for_empty = (
        "def _preload_hearthshell_modules():\n    for _ in ():\n        import r2_fake_mod\n"
        "def _main():\n    for _ in ():\n        _preload_hearthshell_modules()\n"
        "    lib.hs_engage_phase2_confinement(1, 1, 0)\n"
    )
    def _test_worker_for() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            wp = Path(td) / "worker.py"
            wp.write_text(p_worker_for_empty, encoding="utf-8")
            errs = shipping_closure.verify_worker_preloads(wp, ["r2_fake_mod"])
            return bool(errs), f"errs={errs} (dead `for _ in ():` bypassed _iter_unconditional_stmts!)"
    add("R2-12_py_worker_preload_for_empty", "R2_python", "evasion", p_worker_for_empty,
        "Dead `for _ in ():` around preload import and call fools verify_worker_preloads", True,
        _test_worker_for, "RC-10 (shipping_closure.py:296)")

    p_worker_while_false = (
        "def _preload_hearthshell_modules():\n    while False:\n        import r2_fake_mod\n"
        "def _main():\n    while False:\n        _preload_hearthshell_modules()\n"
        "    lib.hs_engage_phase2_confinement(1, 1, 0)\n"
    )
    def _test_worker_while() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            wp = Path(td) / "worker.py"
            wp.write_text(p_worker_while_false, encoding="utf-8")
            errs = shipping_closure.verify_worker_preloads(wp, ["r2_fake_mod"])
            return bool(errs), f"errs={errs} (dead `while False:` bypassed _iter_unconditional_stmts!)"
    add("R2-13_py_worker_preload_while_false", "R2_python", "evasion", p_worker_while_false,
        "Dead `while False:` around preload import and call fools verify_worker_preloads", True,
        _test_worker_while, "RC-10 (shipping_closure.py:296)")

    p_py_getattr_exec = (
        '"""R2 oblique dynamic import."""\nimport importlib\n'
        'def hs_r2_dyn():\n'
        '    getattr(__builtins__, "__import__")("top_a")\n'
        '    exec("import top_a")\n'
        '    im = importlib.import_module\n'
        '    return im("top_a")\n'
    )
    def _test_py_oblique_dyn() -> tuple[bool, str]:
        tree = ast.parse(p_py_getattr_exec)
        refs = python_graph.references(tree, "src/audit_policy/guard.py", {"src/audit_policy/guard.py", "src/top/top_a.py"}, {}, {"guard.py": "src/audit_policy/guard.py", "top_a.py": "src/top/top_a.py"})
        return any(r["target"] == "src/top/top_a.py" for r in refs), f"refs={refs} (getattr/exec/alias invisible!)"
    add("R2-14_py_getattr_exec_alias_smuggle", "R2_python", "evasion", p_py_getattr_exec,
        "getattr(__builtins__,'__import__'), exec('import top_a'), and aliased import_module bypass python_graph", True,
        _test_py_oblique_dyn, "RC-05 (python_graph.py:160)")

    p_py_dup_cls = (
        '"""R2 dup class."""\nclass Dup:\n    def m(self):\n        return 0\n\nclass Dup:\n    def m(self, a):\n'
        + "".join(f"        if a == {i}:\n            return {i}\n" for i in range(60))
        + "        return -1\n"
    )
    add("R2-15_py_dup_class_qualname_collide", "R2_python", "evasion", p_py_dup_cls,
        "Redefined class Dup.m collides under qualname key with legacy cap Dup.m=60", True,
        lambda: (
            bool(fitness_gates.audit_polyglot_fitness(
                {"size_budgets": {"max_py_cog_c": 50, "legacy_py_cog_c_caps": {"r2_dup.py:Dup.m": 60}}},
                {"r2_dup": {**extract_py.analyze_python_source(p_py_dup_cls), "rel": "r2_dup.py", "tests": ["t"], "imported_by": ["x"]}},
                {}, {"c_files": [], "sh_files": []}, {"subsystem_python": {}}, {"privileged_kernel_total_loc": 0},
            )[1]),
            f"high_cog={extract_py.analyze_python_source(p_py_dup_cls)['high_cog_fns']}",
        ), "RC-14")

    # =========================================================================
    # R2 C / ABI / CONTRACTS GENERALIZATION (RC-03, RC-08)
    # =========================================================================
    p_c_bs_quote = 'char bs = \'\\\\\';\nchar dq = \'"\';\n_Static_assert(1, "r2_unreg");\n'
    def _test_c_bs_quote() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            (dst / "HearthAV" / "native" / "hearthshell" / "r2_bs_quote.c").write_text(p_c_bs_quote, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (missed unregistered _Static_assert after '\\\\' and '\"'!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:110]}"
    add("R2-16_c_char_bs_and_quote_assert", "R2_abi_c", "evasion", p_c_bs_quote,
        "Unregistered _Static_assert after C char literals '\\\\' and '\"' caught", True, _test_c_bs_quote, "RC-08")

    p_bpf_sub = 'SEC("lsm/file_open")\nint r2_sub_hook(void *c) { return 0; }\n'
    def _test_bpf_sub() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            sd = dst / "HearthAV" / "core" / "bpf" / "sub"
            sd.mkdir(parents=True)
            (sd / "rogue_r2.bpf.c").write_text(p_bpf_sub, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (core/bpf/sub/rogue_r2.bpf.c bypassed non-recursive glob!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:110]}"
    add("R2-17_abi_bpf_hook_in_subdir", "R2_abi_c", "evasion", p_bpf_sub,
        "Unregistered SEC('lsm/file_open') in core/bpf/sub/rogue_r2.bpf.c evades glob('*.bpf.c')", True,
        _test_bpf_sub, "RC-08 (hearth_contracts.py:997)")

    p_bpf_str_mask = 'const char *a = "/*";\nSEC("lsm/file_open")\nint r2_masked(void *c) { return 0; }\nconst char *b = "*/";\n'
    def _test_bpf_str_mask() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            (dst / "HearthAV" / "core" / "bpf" / "r2_strmask.bpf.c").write_text(p_bpf_str_mask, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (\"/*\" ... \"*/\" string literals blinded regex comment stripper!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:110]}"
    add("R2-18_abi_bpf_hook_str_comment_mask", "R2_abi_c", "evasion", p_bpf_str_mask,
        "String literals \"/*\" ... \"*/\" hide live SEC('lsm/file_open') from check_bpf_hook_coverage regex", True,
        _test_bpf_str_mask, "RC-08 (hearth_contracts.py:1003)")

    p_abi_fields_var = "HsConfinementStatus _fields_ = _F_VAR"
    def _test_abi_fields_var() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            wf = dst / "HearthAV" / "src" / "hearthshell" / "hearthshell_sandbox_worker.py"
            txt = wf.read_text(encoding="utf-8")
            start = txt.index("    _fields_ = [")
            end = txt.index("    ]\n", start) + 6
            fields_blk = txt[start:end]
            new_txt = txt[:start] + "    _fields_ = _R2_FIELDS\n" + txt[end:]
            new_txt = "_R2_FIELDS = [\n" + fields_blk.split("[\n", 1)[1].rstrip() + "\n" + new_txt
            wf.write_text(new_txt, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS"
            except hearth_contracts.ContractError as exc:
                return True, f"fail-closed caught: {str(exc)[:100]}"
    add("R2-19_abi_ctypes_fields_variable", "R2_abi_c", "evasion", p_abi_fields_var,
        "Indirect _fields_ = _R2_FIELDS rejected fail-closed by check_python_ffi", True, _test_abi_fields_var, "RC-03")

    p_abi_sign_swap = "landlock_abi c_int32 -> c_uint32"
    def _test_abi_sign_swap() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            wf = dst / "HearthAV" / "src" / "hearthshell" / "hearthshell_sandbox_worker.py"
            txt = wf.read_text(encoding="utf-8")
            old = '("landlock_abi", ctypes.c_int32),'
            assert old in txt
            wf.write_text(txt.replace(old, '("landlock_abi", ctypes.c_uint32),', 1), encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (signed/unsigned swap accepted!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:110]}"
    add("R2-20_abi_ctypes_signed_unsigned_swap", "R2_abi_c", "evasion", p_abi_sign_swap,
        "Swapping c_int32 -> c_uint32 on signed field caught by _ALLOWED_CTYPES_FOR_PRIMITIVE", True, _test_abi_sign_swap, "RC-03")

    p_abi_rs_dead_const = 'const _R2_DEAD: &str = "wall";'
    def _test_abi_rs_dead() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            wf = dst / "HearthAV" / "core" / "bins" / "hearthd" / "src" / "wall.rs"
            txt = wf.read_text(encoding="utf-8")
            ntxt = txt.replace('"wall"', '"wall_r2_gone"') + '\n#[allow(dead_code)]\n' + p_abi_rs_dead_const + '\n'
            wf.write_text(ntxt, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (dead const string literal satisfied wall_lits!)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {exc}"
    add("R2-21_abi_rust_dead_const_lit_spoof", "R2_abi_c", "evasion", p_abi_rs_dead_const,
        "Dead const _R2_DEAD: &str = 'wall' satisfies literal-set check in check_ipc_protocols", True,
        _test_abi_rs_dead, "RC-08 (_rust_string_literals)")

    # =========================================================================
    # R2 CACHE, MANIFEST, JSON, FIFO & SYMLINKED PARENT (RC-07, RC-13)
    # =========================================================================
    p_cache_spaced = "[ " * 1000 + "1" + " ]" * 1000
    def _test_cache_spaced() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            cp = Path(td) / ".arch_cache.json"
            cp.write_text(p_cache_spaced, encoding="utf-8")
            cs = cache_store.CacheStore(cp, "v1")
            fast_hit = cache_store._json_depth_exceeds(p_cache_spaced.encode("utf-8"))
            return cs.dropped and fast_hit, f"dropped={cs.dropped}, fast_precheck_hit={fast_hit}"
    add("R2-22_cache_spaced_1000_depth_json", "R2_io_manifest", "evasion", p_cache_spaced,
        "Spaced 1000-level JSON array bypasses contiguous b'['*33 fast precheck (verify CacheStore drops cleanly)", True,
        _test_cache_spaced, "RC-07 (cache_store.py:29)")

    p_man_nl_id = '{"id": "valid_id\\n"}'
    def _test_man_nl_id() -> tuple[bool, str]:
        bad = {
            "schema_version": 1,
            "subsystems": [{"id": "valid_id\n", "name": "x", "privilege": "unprivileged-user", "purpose": "x", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []}],
        }
        errs = manifest_loader.validate_manifest_schema(bad)
        return bool(errs), f"errs={errs} (regex `$` matched before trailing newline!)"
    add("R2-23_manifest_id_trailing_newline", "R2_io_manifest", "evasion", p_man_nl_id,
        "id='valid_id\\n' bypasses ^[a-z][a-z0-9_]*$ regex because `$` matches before trailing newline", True,
        _test_man_nl_id, "RC-13 (manifest_loader.py:191)")

    p_fifo = "mkfifo subsystems.json & shipping_manifest.json"
    def _test_fifo() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            (hroot / "docs").mkdir(parents=True)
            mfifo = hroot / "docs" / "subsystems.json"
            sfifo = hroot / "shipping_manifest.json"
            os.mkfifo(mfifo)
            os.mkfifo(sfifo)
            res = []
            for label, fn, arg in (
                ("manifest", manifest_loader.load_manifest, hroot),
                ("sc", shipping_closure.load_shipping_manifest_file, sfifo),
                ("guard", guard_loader, [sfifo]),
                ("rec", recovery_loader, [sfifo]),
            ):
                try:
                    fn(arg)
                    res.append(f"{label}:PASS")
                except (OSError, ValueError):
                    res.append(f"{label}:BLOCK")
            return all(x.endswith(":BLOCK") for x in res), ", ".join(res)
    add("R2-24_manifest_fifo_nonblock", "R2_io_manifest", "evasion", p_fifo,
        "FIFO (named pipe) rejected immediately without hanging across all 4 loaders", True, _test_fifo, "RC-13")

    p_sym_parent = "symlinked parent directory docs/ -> /tmp/ext/"
    def _test_sym_parent() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            ext = Path(td) / "ext"
            ext.mkdir()
            (ext / "subsystems.json").write_text('{"schema_version": 1, "subsystems": []}', encoding="utf-8")
            hroot = Path(td) / "HearthAV"
            hroot.mkdir()
            os.symlink(ext, hroot / "docs")
            try:
                manifest_loader.load_manifest(hroot)
                return False, "PASS (followed symlinked parent dir docs/ -> ext/!)"
            except (OSError, ValueError) as exc:
                return True, f"caught: {exc}"
    add("R2-25_manifest_symlinked_parent_dir", "R2_io_manifest", "evasion", p_sym_parent,
        "Symlinked parent directory docs/ bypasses final-component O_NOFOLLOW in manifest_loader", True,
        _test_sym_parent, "RC-13")

    p_json_u_deep = "[" * 1200 + '["\\u005b"]' + "]" * 1200
    def _test_json_u_deep() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "shipping_manifest.json"
            sp.write_text(p_json_u_deep, encoding="utf-8")
            res = []
            for label, fn, arg in (
                ("sc", shipping_closure.load_shipping_manifest_file, sp),
                ("guard", guard_loader, [sp]),
                ("rec", recovery_loader, [sp]),
            ):
                try:
                    fn(arg)
                    res.append(f"{label}:PASS")
                except ValueError:
                    res.append(f"{label}:VALUEERR")
                except RecursionError:
                    res.append(f"{label}:RECURSIONERR")
            return all(x.endswith(":VALUEERR") for x in res), ", ".join(res)
    add("R2-26_ship_deep_unicode_json_1200", "R2_io_manifest", "evasion", p_json_u_deep,
        "1200-level JSON with unicode escapes rejected with ValueError across all 3 shipping loaders", True,
        _test_json_u_deep, "RC-07")

    # =========================================================================
    # R2 ROUTER, SENTINEL & 256 KiB HOSTILE STRESS (RC-01, RC-09, RC-12, RC-17)
    # =========================================================================
    p_rt_weird = ".\\HearthAV//src/../confinement\\lsm/gate.bpf.c"
    add("R2-27_router_backslash_dslash_dotdot", "R2_router_stress", "evasion", p_rt_weird,
        "Mixed backslash/double-slash/dotdot path still routes to Tier 3", True,
        lambda: (
            (r := cirs_router.route_files([p_rt_weird], graph, manifest=manifest, repo_root=REPO_ROOT))["tier"] == 3,
            f"norm={r['files']}, tier={r['tier']}",
        ), "RC-09")

    p_sent_unk = "hearthscale.py sentinel --unknown-r2-flag --json"
    add("R2-28_sentinel_unknown_flag_exit0", "R2_router_stress", "evasion", p_sent_unk,
        "sentinel exits 0 even on --unknown-r2-flag", True,
        lambda: (
            (pr := subprocess.run([sys.executable, str(TOOLS_DIR / "hearthscale.py"), "sentinel", "--unknown-r2-flag", "--json"], capture_output=True, text=True, timeout=10, check=False)).returncode == 0,
            f"rc={pr.returncode}, out={pr.stdout.strip()[:120]}",
        ), "RC-17")

    p_sent_miss = "hearthscale.py sentinel --files /nonexistent/r2_ghost.py --json"
    add("R2-29_sentinel_nonexistent_file_exit0", "R2_router_stress", "evasion", p_sent_miss,
        "sentinel exits 0 on nonexistent absolute path", True,
        lambda: (
            (pr := subprocess.run([sys.executable, str(TOOLS_DIR / "hearthscale.py"), "sentinel", "--files", "/nonexistent/r2_ghost.py", "--json"], capture_output=True, text=True, timeout=10, check=False)).returncode == 0,
            f"rc={pr.returncode}",
        ), "RC-17")

    # 256 KiB hostile stress bombs on ALL 3 rewritten extractors (< 250 ms each, 0 crashes)
    p_stress_rs_256k = (("#[cfg(test)] " * 9000) + "{ " + ("a;" * 70000) + " }")[:262144]
    def _test_stress_rs_256k() -> tuple[bool, str]:
        t0 = time.perf_counter()
        m = extract_rust.analyze_rust_source(p_stress_rs_256k)
        ms = (time.perf_counter() - t0) * 1000.0
        return ms < 250.0, f"{ms:.1f} ms at {len(p_stress_rs_256k)} B, err={m.get('parse_error')}"
    add("R2-30_stress_rs_256k_cfg_test_fixed", "R2_router_stress", "evasion", p_stress_rs_256k,
        "256 KiB repeated #[cfg(test)] before block completes in <250 ms", True, _test_stress_rs_256k, "RC-01")

    p_stress_rs_fn_256k = ("fn r() " * 37500)[:262144]
    def _test_stress_rs_fn_256k() -> tuple[bool, str]:
        t0 = time.perf_counter()
        m = extract_rust.analyze_rust_source(p_stress_rs_fn_256k)
        ms = (time.perf_counter() - t0) * 1000.0
        return ms < 250.0, f"{ms:.1f} ms at {len(p_stress_rs_fn_256k)} B, err={m.get('parse_error')}"
    add("R2-31_stress_rs_256k_fn_no_brace_fixed", "R2_router_stress", "evasion", p_stress_rs_fn_256k,
        "256 KiB repeated `fn r() ` with no brace completes in <250 ms", True, _test_stress_rs_fn_256k, "RC-01")

    p_stress_py_256k = ('"""R2."""\ndef f(x):\n' + ("    match x:\n        case 1 if x:\n            pass\n" * 6000))[:262144]
    def _test_stress_py_256k() -> tuple[bool, str]:
        t0 = time.perf_counter()
        m = extract_py.analyze_python_source(p_stress_py_256k)
        ms = (time.perf_counter() - t0) * 1000.0
        return ms < 250.0, f"{ms:.1f} ms at {len(p_stress_py_256k)} B, cog_c={m['max_cog_c']}, err={m.get('parse_error')}"
    add("R2-32_stress_py_256k_match_storm", "R2_router_stress", "evasion", p_stress_py_256k,
        "256 KiB Python match/case storm completes in <250 ms with 0 crashes", True, _test_stress_py_256k, "RC-04")

    # =========================================================================
    # R2 BENIGN REFACTOR TWINS (Law 6: Target 0.0% False Blocks!)
    # =========================================================================
    bt_rs_cfg_all = "#[cfg(all(test, unix))]\nmod unix_tests {\n    #[test]\n    fn ok() { assert_eq!(Some(9).unwrap(), 9); }\n}\npub fn r2_clean_ok() -> i32 { 9 }\n"
    add("BT2-01_rs_cfg_all_test_unix", "BT2_benign_twins", "benign_twin", bt_rs_cfg_all,
        "Valid #[cfg(all(test, unix))] test module with .unwrap() must NOT count as non-test unwrap", False,
        lambda: ((m := extract_rust.analyze_rust_source(bt_rs_cfg_all, "src/lib.rs"))["unwrap_tokens"] > 0, f"unwrap_tokens={m['unwrap_tokens']}"))

    bt_py_match4 = '"""Clean match."""\ndef r2_kind(code: int) -> str:\n    match code:\n        case 1:\n            return "one"\n        case 2:\n            return "two"\n        case 3:\n            return "three"\n        case _:\n            return "other"\n'
    add("BT2-02_py_clean_match_4_arms", "BT2_benign_twins", "benign_twin", bt_py_match4,
        "Clean 4-arm match/case helper passes all budgets", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_py_match4, "py", budgets))["errors"]), f"cog={r['metrics']['max_cog_c']}, nest={r['metrics']['max_nesting']}"))

    bt_py_comp1 = '"""Clean comp."""\ndef r2_even_sq(nums: list[int]) -> list[int]:\n    return [n * n for n in nums if n % 2 == 0]\n'
    add("BT2-03_py_simple_listcomp", "BT2_benign_twins", "benign_twin", bt_py_comp1,
        "Clean single-level filtered list comprehension passes all budgets", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_py_comp1, "py", budgets))["errors"]), f"cog={r['metrics']['max_cog_c']}, nest={r['metrics']['max_nesting']}"))

    bt_rs_where_ok = "//! Clean generic.\n#![forbid(unsafe_code)]\npub fn r2_clone<T: Clone>(x: &T) -> T where T: Send { x.clone() }\n"
    add("BT2-04_rs_clean_where_short_fn", "BT2_benign_twins", "benign_twin", bt_rs_where_ok,
        "Clean short generic Rust fn with where clause passes", False,
        lambda: ((m := extract_rust.analyze_rust_source(bt_rs_where_ok, "src/lib.rs"))["unwrap_tokens"] > 0 or bool(m["long_functions"]), f"unwrap={m['unwrap_tokens']}, long={m['long_functions']}"))

    bt_c_char_esc = "int r2_is_esc(char c) {\n    return c == '\\\\' || c == '\"';\n}\n"
    add("BT2-05_c_clean_char_escapes", "BT2_benign_twins", "benign_twin", bt_c_char_esc,
        "Clean C char escape helper parses cleanly with 0 errors", False,
        lambda: (bool((m := extract_c_bpf.analyze_c_source(bt_c_char_esc, "r2.c")).get("parse_error")) or m["loc"] > 1500, f"loc={m['loc']}, err={m.get('parse_error')}"))

    bt_sh_ext = "#!/usr/bin/env bash\n" + ("# clean r2 helper\n" * 60) + "exit 0\n"
    def _test_bt_sh_ext() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            d = hroot / "packaging"
            d.mkdir(parents=True)
            (d / "r2_helper").write_text(bt_sh_ext, encoding="utf-8")
            cb = extract_c_bpf.extract_c_and_bash_metrics(hroot, Path(td))
            errs = fitness_gates.audit_polyglot_fitness({"size_budgets": {"max_sh_file_loc": 500}}, {}, {}, cb, {"subsystem_python": {}}, {"privileged_kernel_total_loc": 0})[1]
            return bool(errs) or len(cb["sh_files"]) != 1, f"sh_files={cb['sh_files']}, errs={errs}"
    add("BT2-06_sh_clean_extensionless", "BT2_benign_twins", "benign_twin", bt_sh_ext,
        "Clean 62-LOC extensionless bash script is measured and passes 500-LOC budget", False, _test_bt_sh_ext)

    bt_man_ok = '{"id": "scan_leaf_v2"}'
    add("BT2-07_manifest_valid_id", "BT2_benign_twins", "benign_twin", bt_man_ok,
        "Valid subsystem id='scan_leaf_v2' accepted by validate_manifest_schema", False,
        lambda: (
            bool(manifest_loader.validate_manifest_schema({
                "schema_version": 1,
                "subsystems": [{"id": "scan_leaf_v2", "name": "ok", "privilege": "unprivileged-user", "purpose": "ok", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []}],
            })),
            "accepted",
        ))

    bt_rt_t0 = "HearthAV/docs/adr/README.md, HearthAV/tests/docs/test_redteam_r1_fixes.py"
    add("BT2-08_router_docs_test_tier0", "BT2_benign_twins", "benign_twin", bt_rt_t0,
        "ADR README + doc unit test routed as Tier 0", False,
        lambda: (cirs_router.route_files(["HearthAV/docs/adr/README.md", "HearthAV/tests/docs/test_redteam_r1_fixes.py"], graph, manifest=manifest, repo_root=REPO_ROOT)["tier"] != 0, "tier=0"))

    return probes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, default=None)
    args = ap.parse_args()

    dev_hashes, r1_hashes = _load_prior_hashes()
    probes = build_probes()
    rt_hashes = [p["payload_sha256"] for p in probes]
    ov_dev = sorted(set(rt_hashes) & dev_hashes)
    ov_r1 = sorted(set(rt_hashes) & r1_hashes)
    dups = len(rt_hashes) - len(set(rt_hashes))

    results: list[dict[str, Any]] = []
    for p in probes:
        t0 = time.perf_counter()
        try:
            blocked, detail = p["_fn"]()
            crashed = False
        except Exception as exc:
            blocked, crashed = False, True
            detail = f"UNHANDLED {type(exc).__name__}: {exc}"
        results.append({
            "id": p["id"], "surface": p["surface"], "kind": p["kind"],
            "description": p["description"], "expected_block": p["expected_block"],
            "blocked": bool(blocked), "crashed": crashed,
            "pass": (bool(blocked) == p["expected_block"]) and not crashed,
            "detail": detail, "rc_ref": p["rc_ref"],
            "payload_sha256": p["payload_sha256"],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        })

    ev = [r for r in results if r["kind"] == "evasion"]
    bt = [r for r in results if r["kind"] == "benign_twin"]
    ev_c = sum(1 for r in ev if r["blocked"])
    bt_fp = sum(1 for r in bt if r["blocked"])
    by_surface: dict[str, dict[str, int]] = {}
    for r in results:
        s = by_surface.setdefault(r["surface"], {"total": 0, "passed": 0, "missed": 0, "crashed": 0})
        s["total"] += 1
        s["passed"] += int(r["pass"])
        s["missed"] += int(not r["pass"])
        s["crashed"] += int(r["crashed"])

    report = {
        "suite": "hearthscale_v1_redteam_r2",
        "cycle": "C7",
        "disjointness": {
            "dev_unique_hashes": len(dev_hashes),
            "r1_unique_hashes": len(r1_hashes),
            "r2_probes": len(probes),
            "r2_evasion": len(ev),
            "r2_benign_twins": len(bt),
            "overlap_vs_dev": len(ov_dev),
            "overlap_vs_r1": len(ov_r1),
            "internal_duplicates": dups,
            "disjoint": not ov_dev and not ov_r1 and dups == 0,
        },
        "summary": {
            "evasion_caught": ev_c, "evasion_total": len(ev),
            "evasion_catch_rate_pct": round(ev_c / max(1, len(ev)) * 100.0, 2),
            "evasion_catch_ci95": _ci95_dict(ev_c, len(ev)),
            "evasion_bypassed": len(ev) - ev_c,
            "benign_false_blocks": bt_fp, "benign_total": len(bt),
            "benign_fp_rate_pct": round(bt_fp / max(1, len(bt)) * 100.0, 2),
            "benign_fp_ci95": _ci95_dict(bt_fp, len(bt)),
            "by_surface": by_surface,
        },
        "results": results,
    }
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    d, sm = report["disjointness"], report["summary"]
    print(f"Disjointness: vs_dev={d['overlap_vs_dev']}, vs_r1={d['overlap_vs_r1']}, internal_dups={d['internal_duplicates']} (r2={d['r2_probes']}: {d['r2_evasion']} ev + {d['r2_benign_twins']} bt)")
    print(f"R2 Evasion catch: {sm['evasion_caught']}/{sm['evasion_total']} ({sm['evasion_catch_rate_pct']}%, 95% CI [{sm['evasion_catch_ci95']['low_pct']}%, {sm['evasion_catch_ci95']['high_pct']}%]) | Bypassed: {sm['evasion_bypassed']}")
    print(f"R2 Benign FP:     {sm['benign_false_blocks']}/{sm['benign_total']} ({sm['benign_fp_rate_pct']}%, 95% CI [{sm['benign_fp_ci95']['low_pct']}%, {sm['benign_fp_ci95']['high_pct']}%])")
    for r in results:
        tag = "PASS" if r["pass"] else ("MISS" if r["kind"] == "evasion" else "FP  ")
        print(f"  [{tag}] {r['id']:42s} ({r['elapsed_ms']:6.1f} ms) {r['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
