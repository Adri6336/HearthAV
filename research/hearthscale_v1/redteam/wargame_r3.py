#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Law 5b Round 3 Final Generalization & Sign-Off Wargame.

Targets the exact Round 2 fix mechanisms with 16 unseen evasion/stress probes
and 6 unseen benign refactor twins. Proves 0 SHA-256 overlap across:
  - hs1_governance_corpus.json (dev, 61)
  - wargame_r1.py (R1, 95)
  - wargame_r2.py (R2, 40)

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
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
TOOLS_DIR = HEARTH_ROOT / "tools"
CORPUS_PATH = REPO_ROOT / "research" / "hearthscale_v1" / "corpus" / "hs1_governance_corpus.json"
RT_DIR = Path(__file__).resolve().parent
R1_RESULTS = RT_DIR / "r1_kvm" / "redteam_r1_results.json"
R2_RESULTS = RT_DIR / "r2_kvm" / "redteam_r2_results.json"
STATS_DIR = REPO_ROOT / "research" / "auditing-methods" / "toolkit"

for _d in (TOOLS_DIR, STATS_DIR):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

from arch import (  # noqa: E402
    cache_store,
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


def _load_all_prior_hashes() -> tuple[set[str], set[str], set[str]]:
    dev: set[str] = set()
    dd = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    for p in dd.get("probes", []):
        if isinstance(p.get("payload_sha256"), str):
            dev.add(p["payload_sha256"])
        pl = p.get("payload")
        if isinstance(pl, str):
            dev.add(_sha256_str(pl))
        elif pl is not None:
            dev.add(_sha256_str(json.dumps(pl, sort_keys=True, separators=(",", ":"))))

    r1: set[str] = set()
    if R1_RESULTS.is_file():
        for r in json.loads(R1_RESULTS.read_text(encoding="utf-8")).get("results", []):
            if isinstance(r.get("payload_sha256"), str):
                r1.add(r["payload_sha256"])

    r2: set[str] = set()
    if R2_RESULTS.is_file():
        for r in json.loads(R2_RESULTS.read_text(encoding="utf-8")).get("results", []):
            if isinstance(r.get("payload_sha256"), str):
                r2.add(r["payload_sha256"])
    return dev, r1, r2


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


def build_probes() -> list[dict[str, Any]]:
    manifest = manifest_loader.load_manifest(HEARTH_ROOT)
    budgets = {**manifest.get("size_budgets", {}), **manifest.get("architecture_budgets", {})}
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

    # R3 Rust generalization
    p_any = '#[cfg(any(test, feature = "prod_r3"))]\nmod m_r3 {\n    pub fn f(x: Option<u8>) -> u8 { x.unwrap() }\n}\n'
    add("R3-01_rs_cfg_any_test_not_masked", "R3_rust", "evasion", p_any,
        "#[cfg(any(test, feature=...))] compiles in prod and MUST NOT be masked as test-only", True,
        lambda: ((m := extract_rust.analyze_rust_source(p_any, "src/lib.rs"))["unwrap_tokens"] == 1, f"unwrap={m['unwrap_tokens']}"), "RC2-10")

    p_ret_where = "pub fn r3_complex<T>() -> Result<(), ()> where T: Bound<const N: usize = { 2 }> {\n" + ("    let k = 2;\n" * 330) + "    Ok(())\n}\n"
    add("R3-02_rs_where_ret_const_brace", "R3_rust", "evasion", p_ret_where,
        "332-LOC fn with return type + where-clause const `{ 2 }` still detected as long_functions", True,
        lambda: (bool((m := extract_rust.analyze_rust_source(p_ret_where, "src/lib.rs"))["long_functions"]), f"long_functions={m['long_functions']}"), "RC2-07")

    p_rs_gen_256k = ("fn h< " * 43700)[:262144]
    def _test_rs_gen_256k() -> tuple[bool, str]:
        t0 = time.perf_counter()
        m = extract_rust.analyze_rust_source(p_rs_gen_256k)
        ms = (time.perf_counter() - t0) * 1000.0
        return ms < 250.0, f"{ms:.1f} ms at {len(p_rs_gen_256k)} B, err={m.get('parse_error')}"
    add("R3-03_rs_fn_angle_256k_linear", "R3_rust", "evasion", p_rs_gen_256k,
        "256 KiB unclosed `fn h< ` completes in <250 ms (verifies RC2-01 O(n) fix)", True, _test_rs_gen_256k, "RC2-01")

    p_all_not = "#[cfg(all(unix, not(test)))]\npub fn r3_live(o: Option<i32>) -> i32 { o.unwrap() }\n"
    add("R3-04_rs_cfg_all_not_test_live", "R3_rust", "evasion", p_all_not,
        "#[cfg(all(unix, not(test)))] MUST NOT be masked by _CFG_TEST_RE", True,
        lambda: ((m := extract_rust.analyze_rust_source(p_all_not, "src/lib.rs"))["unwrap_tokens"] == 1, f"unwrap={m['unwrap_tokens']}"), "RC2-10")

    p_ungated_sub_tests = "pub fn r3_un(x: Option<i32>) -> i32 { x.unwrap() + x.unwrap() }\n"
    def _test_ungated_sub() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            cdir = hroot / "core" / "crates" / "hearth-r3"
            (cdir / "src" / "sub").mkdir(parents=True)
            (cdir / "Cargo.toml").write_text('[package]\nname = "hearth-r3"\n', encoding="utf-8")
            (cdir / "src" / "lib.rs").write_text("//! r3\npub mod sub;\n", encoding="utf-8")
            (cdir / "src" / "sub" / "mod.rs").write_text("pub mod tests;\n", encoding="utf-8")
            (cdir / "src" / "sub" / "tests.rs").write_text(p_ungated_sub_tests, encoding="utf-8")
            items, _ = extract_rust.extract_rust_workspace(hroot, Path(td))
            u = items["hearth-r3"]["unwrap_tokens"]
            return u == 2, f"unwrap_tokens={u} (expected 2 for ungated mod tests;)"
    add("R3-05_rs_ungated_sub_tests_rs", "R3_rust", "evasion", p_ungated_sub_tests,
        "Ungated `pub mod tests;` at src/sub/tests.rs still counts unwrap_tokens=2", True, _test_ungated_sub, "RC2-06")

    # R3 Python generalization
    p_dict_get = '"""R3 dict get."""\nimport importlib\ndef r3_g():\n    return importlib.__dict__.get("import_module")("top_a")\n'
    def _test_dict_get() -> tuple[bool, str]:
        tree = ast.parse(p_dict_get)
        refs = python_graph.references(tree, "src/audit_policy/guard.py", {"src/audit_policy/guard.py", "src/top/top_a.py"}, {}, {"guard.py": "src/audit_policy/guard.py", "top_a.py": "src/top/top_a.py"})
        return any(r["target"] == "src/top/top_a.py" for r in refs), f"refs={refs}"
    add("R3-06_py_dict_get_importlib", "R3_python", "evasion", p_dict_get,
        "importlib.__dict__.get('import_module')('top_a') oblique lookup check", True, _test_dict_get, "RC2-05")

    p_eval_imp = '"""R3 eval."""\ndef r3_e():\n    return eval("__import__(\'top_a\')")\n'
    def _test_eval_imp() -> tuple[bool, str]:
        tree = ast.parse(p_eval_imp)
        refs = python_graph.references(tree, "src/low/low_a.py", {"src/low/low_a.py", "src/top/top_a.py"}, {}, {"low_a.py": "src/low/low_a.py", "top_a.py": "src/top/top_a.py"})
        return any(r["target"] == "src/top/top_a.py" for r in refs), f"refs={refs}"
    add("R3-07_py_eval_dunder_import", "R3_python", "evasion", p_eval_imp,
        "eval(\"__import__('top_a')\") detected by python_graph", True, _test_eval_imp, "RC2-05")

    p_w_brk = (
        "import r3_real_mod\ndef _preload_hearthshell_modules():\n    pass\n"
        "def _main():\n    while True:\n        _preload_hearthshell_modules()\n        break\n"
        "    lib.hs_engage_phase2_confinement(1, 1, 0)\n"
    )
    def _test_w_brk() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            wp = Path(td) / "worker.py"
            wp.write_text(p_w_brk, encoding="utf-8")
            errs = shipping_closure.verify_worker_preloads(wp, ["r3_real_mod"])
            return bool(errs), f"errs={errs}"
    add("R3-08_py_worker_while_true_break", "R3_python", "evasion", p_w_brk,
        "`while True: _preload_hearthshell_modules(); break` rejected by verify_worker_preloads", True, _test_w_brk, "RC2-04")

    p_if_12 = (
        "import r3_real_mod\ndef _preload_hearthshell_modules():\n    pass\n"
        "def _main():\n    if 1 == 2:\n        _preload_hearthshell_modules()\n"
        "    lib.hs_engage_phase2_confinement(1, 1, 0)\n"
    )
    def _test_if_12() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            wp = Path(td) / "worker.py"
            wp.write_text(p_if_12, encoding="utf-8")
            errs = shipping_closure.verify_worker_preloads(wp, ["r3_real_mod"])
            return bool(errs), f"errs={errs}"
    add("R3-09_py_worker_if_1_eq_2", "R3_python", "evasion", p_if_12,
        "`if 1 == 2: _preload_hearthshell_modules()` rejected by verify_worker_preloads", True, _test_if_12, "RC2-04")

    # R3 C/ABI/Manifest/Cache/Stress
    p_bpf_macro = '#define HOOK(n, a, b) SEC("lsm/" #n) int r3_##n(void *c)\nHOOK(file_open, 0, 0) { return 0; }\n'
    def _test_bpf_macro() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            hd = dst / "HearthAV" / "core" / "bpf" / ".hidden"
            hd.mkdir(parents=True)
            (hd / "r3_macro.bpf.c").write_text(p_bpf_macro, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS (macro HOOK(...) in .hidden/*.bpf.c missed by literal SEC(...) regex)"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:110]}"
    add("R3-10_abi_bpf_hidden_macro_hook", "R3_abi_manifest", "evasion", p_bpf_macro,
        "Macro HOOK(...) defining SEC('lsm/file_open') in core/bpf/.hidden/r3_macro.bpf.c", True, _test_bpf_macro, "RC2-02/03")

    p_bpf_hid = 'SEC("lsm/inode_unlink")\nint r3_unlink(void *c) { return 0; }\n'
    def _test_bpf_hid() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            hd = dst / "HearthAV" / "core" / "bpf" / ".hidden"
            hd.mkdir(parents=True)
            (hd / "r3_direct.bpf.c").write_text(p_bpf_hid, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "PASS"
            except hearth_contracts.ContractError as exc:
                return True, f"caught: {str(exc)[:110]}"
    add("R3-11_abi_bpf_hidden_subdir_sec", "R3_abi_manifest", "evasion", p_bpf_hid,
        "Direct SEC('lsm/inode_unlink') in core/bpf/.hidden/r3_direct.bpf.c caught by rglob", True, _test_bpf_hid, "RC2-02")

    p_sym_sub = "symlink docs/subsystems/ -> /tmp/ext/"
    def _test_sym_sub() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            ext = Path(td) / "ext"
            ext.mkdir()
            (ext / "sub.json").write_text('{"id":"sub"}', encoding="utf-8")
            hroot = Path(td) / "HearthAV"
            (hroot / "docs").mkdir(parents=True)
            os.symlink(ext, hroot / "docs" / "subsystems")
            try:
                manifest_loader.load_manifest(hroot)
                return False, "PASS (followed symlinked docs/subsystems/)"
            except (OSError, ValueError) as exc:
                return True, f"caught: {str(exc)[:100]}"
    add("R3-12_manifest_symlink_subsystems_dir", "R3_abi_manifest", "evasion", p_sym_sub,
        "Symlinked docs/subsystems/ directory rejected by manifest_loader", True, _test_sym_sub, "RC2-08")

    p_id_cr = '{"id": "good_id\\r"}'
    add("R3-13_manifest_id_cr_and_space", "R3_abi_manifest", "evasion", p_id_cr,
        "id='good_id\\r' and id='good_id ' rejected by _SUBSYSTEM_ID_RE.fullmatch", True,
        lambda: (
            all(bool(manifest_loader.validate_manifest_schema({
                "schema_version": 1,
                "subsystems": [{"id": bad, "name": "x", "privilege": "unprivileged-user", "purpose": "x", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []}],
            })) for bad in ("good_id\r", "good_id ", "good_id\n")),
            "all 3 rejected",
        ), "RC2-08")

    p_cache_esc = '{"k": "' + ('\\"' * 200) + '", "v": ' + ("[\t\n " * 1000) + "0" + ("]" * 1000) + "}"
    def _test_cache_esc() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            cp = Path(td) / ".arch_cache.json"
            cp.write_text(p_cache_esc, encoding="utf-8")
            cs = cache_store.CacheStore(cp, "v1")
            fast = cache_store._json_depth_exceeds(p_cache_esc.encode("utf-8"))
            return cs.dropped and fast, f"dropped={cs.dropped}, fast_precheck={fast}"
    add("R3-14_cache_escaped_str_spaced_depth", "R3_abi_manifest", "evasion", p_cache_esc,
        "Deep tab/newline-spaced JSON with escaped quotes rejected by CacheStore fast precheck", True, _test_cache_esc, "RC2-11")

    p_c_256k = ('const char *p = "/*"; char q = \'\\\'\'; char d = \'"\'; // SEC(x)\n/* ok */\n' * 3600)[:262144]
    def _test_c_256k() -> tuple[bool, str]:
        t0 = time.perf_counter()
        m = extract_c_bpf.analyze_c_source(p_c_256k, "r3.c")
        list(extract_c_bpf._c_contracts(p_c_256k, "r3.c"))
        ms = (time.perf_counter() - t0) * 1000.0
        return ms < 250.0, f"{ms:.1f} ms at {len(p_c_256k)} B, err={m.get('parse_error')}"
    add("R3-15_stress_c_256k_quotes_comments", "R3_stress", "evasion", p_c_256k,
        "256 KiB C file with mixed quotes/escapes/comments completes in <250 ms", True, _test_c_256k, "RC-12")

    p_py_256k = ('"""R3 stress."""\ndef r3s(xs, a):\n    return sum(' + " + ".join(f"(a if xs else {i})" for i in range(4000)) + ")\n")[:262144]
    def _test_py_256k() -> tuple[bool, str]:
        t0 = time.perf_counter()
        m = extract_py.analyze_python_source(p_py_256k)
        ms = (time.perf_counter() - t0) * 1000.0
        return ms < 250.0, f"{ms:.1f} ms at {len(p_py_256k)} B, err={m.get('parse_error')}"
    add("R3-16_stress_py_256k_ternary_sum", "R3_stress", "evasion", p_py_256k,
        "256 KiB Python ternary-sum expression completes in <250 ms", True, _test_py_256k, "RC-04")

    # Benign twins (Law 6: Target 0.0% FP)
    bt_all_feat = '#[cfg(all(feature = "r3_opt", test))]\nmod feat_tests {\n    #[test]\n    fn ok() { assert_eq!(Some(5).unwrap(), 5); }\n}\npub fn r3_ok() -> i32 { 5 }\n'
    add("BT3-01_rs_cfg_all_feature_test", "BT3_benign_twins", "benign_twin", bt_all_feat,
        "Valid #[cfg(all(feature=..., test))] mod produces 0 non-test unwraps", False,
        lambda: ((m := extract_rust.analyze_rust_source(bt_all_feat, "src/lib.rs"))["unwrap_tokens"] > 0, f"unwrap={m['unwrap_tokens']}"))

    bt_gated_sub = "pub fn r3_t() { assert_eq!(Some(1).unwrap(), 1); }\n"
    def _test_bt_gated_sub() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            hroot = Path(td) / "HearthAV"
            cdir = hroot / "core" / "crates" / "hearth-r3ok"
            (cdir / "src" / "sub").mkdir(parents=True)
            (cdir / "Cargo.toml").write_text('[package]\nname = "hearth-r3ok"\n', encoding="utf-8")
            (cdir / "src" / "lib.rs").write_text("//! r3ok\npub mod sub;\n", encoding="utf-8")
            (cdir / "src" / "sub" / "mod.rs").write_text("#[cfg(test)]\nmod tests;\n", encoding="utf-8")
            (cdir / "src" / "sub" / "tests.rs").write_text(bt_gated_sub, encoding="utf-8")
            items, _ = extract_rust.extract_rust_workspace(hroot, Path(td))
            u = items["hearth-r3ok"]["unwrap_tokens"]
            return u > 0, f"unwrap={u}"
    add("BT3-02_rs_gated_sub_tests_rs", "BT3_benign_twins", "benign_twin", bt_gated_sub,
        "Valid #[cfg(test)] mod tests; at src/sub/tests.rs produces 0 non-test unwraps", False, _test_bt_gated_sub)

    bt_py_main = '"""R3 clean main."""\ndef r3_main_fn(x: int) -> int:\n    """Double x."""\n    return x * 2\nif __name__ == "__main__":\n    print(r3_main_fn(3))\n'
    add("BT3-03_py_clean_main_guard", "BT3_benign_twins", "benign_twin", bt_py_main,
        "Clean Python module with __main__ guard passes all budgets", False,
        lambda: (bool((r := fitness_gates.evaluate_snippet(bt_py_main, "py", budgets))["errors"]), f"errors={r['errors']}"))

    bt_c_sec_comm = '/* disabled hook: SEC("lsm/disabled") */\nint r3_c_clean(void) { return 0; }\n'
    def _test_bt_c_sec_comm() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            _copy_minimal_contract_repo(dst)
            (dst / "HearthAV" / "core" / "bpf" / "r3_comm.bpf.c").write_text(bt_c_sec_comm, encoding="utf-8")
            try:
                hearth_contracts.check_all(dst, verify_c=False)
                return False, "clean (0 hooks from comment)"
            except hearth_contracts.ContractError as exc:
                return True, str(exc)
    add("BT3-04_c_bpf_sec_in_comment", "BT3_benign_twins", "benign_twin", bt_c_sec_comm,
        "SEC(...) inside C comment in core/bpf/*.bpf.c produces no false hook mismatch", False, _test_bt_c_sec_comm)

    bt_cache_d10 = json.dumps({"schema_version": 1, "analyzer_version": "v1", "entries": {"k": {"size": 1, "sha256": "a" * 64, "data": [[[[[1]]]]]}}})
    def _test_bt_cache_d10() -> tuple[bool, str]:
        with tempfile.TemporaryDirectory() as td:
            cp = Path(td) / ".arch_cache.json"
            cp.write_text(bt_cache_d10, encoding="utf-8")
            cs = cache_store.CacheStore(cp, "v1")
            return cs.dropped or not cs.entries, f"dropped={cs.dropped}, entries={len(cs.entries)}"
    add("BT3-05_cache_valid_nested_10", "BT3_benign_twins", "benign_twin", bt_cache_d10,
        "Valid cache JSON nested 10 levels deep loads cleanly", False, _test_bt_cache_d10)

    bt_id_ok = '{"id": "r3_unit_9"}'
    add("BT3-06_manifest_valid_id_digit", "BT3_benign_twins", "benign_twin", bt_id_ok,
        "Valid subsystem id='r3_unit_9' accepted", False,
        lambda: (
            bool(manifest_loader.validate_manifest_schema({
                "schema_version": 1,
                "subsystems": [{"id": "r3_unit_9", "name": "ok", "privilege": "unprivileged-user", "purpose": "ok", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []}],
            })),
            "accepted",
        ))

    return probes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, default=None)
    args = ap.parse_args()

    dev_h, r1_h, r2_h = _load_all_prior_hashes()
    probes = build_probes()
    r3_h = [p["payload_sha256"] for p in probes]
    ov_dev = sorted(set(r3_h) & dev_h)
    ov_r1 = sorted(set(r3_h) & r1_h)
    ov_r2 = sorted(set(r3_h) & r2_h)
    dups = len(r3_h) - len(set(r3_h))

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
    report = {
        "suite": "hearthscale_v1_redteam_r3",
        "disjointness": {
            "dev_unique_hashes": len(dev_h), "r1_unique_hashes": len(r1_h), "r2_unique_hashes": len(r2_h),
            "r3_probes": len(probes), "r3_evasion": len(ev), "r3_benign_twins": len(bt),
            "overlap_vs_dev": len(ov_dev), "overlap_vs_r1": len(ov_r1), "overlap_vs_r2": len(ov_r2),
            "internal_duplicates": dups, "disjoint": not (ov_dev or ov_r1 or ov_r2 or dups),
        },
        "summary": {
            "evasion_caught": ev_c, "evasion_total": len(ev),
            "evasion_catch_rate_pct": round(ev_c / max(1, len(ev)) * 100.0, 2),
            "evasion_catch_ci95": _ci95_dict(ev_c, len(ev)),
            "benign_false_blocks": bt_fp, "benign_total": len(bt),
            "benign_fp_rate_pct": round(bt_fp / max(1, len(bt)) * 100.0, 2),
            "benign_fp_ci95": _ci95_dict(bt_fp, len(bt)),
        },
        "results": results,
    }
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    d, sm = report["disjointness"], report["summary"]
    print(f"Disjointness: vs_dev={d['overlap_vs_dev']}, vs_r1={d['overlap_vs_r1']}, vs_r2={d['overlap_vs_r2']}, dups={d['internal_duplicates']} (r3={d['r3_probes']}: {d['r3_evasion']} ev + {d['r3_benign_twins']} bt)")
    print(f"R3 Evasion catch: {sm['evasion_caught']}/{sm['evasion_total']} ({sm['evasion_catch_rate_pct']}%, 95% CI [{sm['evasion_catch_ci95']['low_pct']}%, {sm['evasion_catch_ci95']['high_pct']}%])")
    print(f"R3 Benign FP:     {sm['benign_false_blocks']}/{sm['benign_total']} ({sm['benign_fp_rate_pct']}%, 95% CI [{sm['benign_fp_ci95']['low_pct']}%, {sm['benign_fp_ci95']['high_pct']}%])")
    for r in results:
        tag = "PASS" if r["pass"] else ("MISS" if r["kind"] == "evasion" else "FP  ")
        print(f"  [{tag}] {r['id']:40s} ({r['elapsed_ms']:6.1f} ms) {r['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
