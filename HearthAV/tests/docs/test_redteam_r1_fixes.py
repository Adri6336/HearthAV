# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests closing all Red-Team Round 1 findings (RC-01..RC-17)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_DIR = REPO_ROOT / "HearthAV" / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from arch import (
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
import hearth_contracts
import hearthscale
import python_graph


def _load_module_from_path(mod_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRedTeamR1Fixes(unittest.TestCase):
    """Focused unit tests verifying every RC-01..RC-17 root-cause fix."""

    def test_rc01_rust_256k_dos_bombs_linear(self) -> None:
        bomb_cfg = ("#[cfg(test)] " * 12000) + "{ " + ("a; " * 15000) + " }"
        t0 = time.perf_counter()
        res_cfg = extract_rust.analyze_rust_source(bomb_cfg, rel="src/lib.rs")
        dt_cfg = (time.perf_counter() - t0) * 1000.0
        self.assertLess(dt_cfg, 250.0, f"cfg(test) bomb took {dt_cfg:.1f} ms")
        self.assertIsNone(res_cfg["parse_error"])

        bomb_fn = "fn f() " * 36000
        self.assertGreaterEqual(len(bomb_fn), 250_000)
        t1 = time.perf_counter()
        res_fn = extract_rust.analyze_rust_source(bomb_fn, rel="src/lib.rs")
        dt_fn = (time.perf_counter() - t1) * 1000.0
        self.assertLess(dt_fn, 250.0, f"fn no-brace bomb took {dt_fn:.1f} ms")
        self.assertEqual(res_fn["long_functions"], [])

    def test_rc02_rust_masking_unclosed_and_paths(self) -> None:
        nested = (
            "#[cfg(test)] mod tests { #[cfg(test)] fn t() { x.unwrap(); } }\n"
            "pub fn prod() { a.unwrap(); b.unwrap(); }\n"
        )
        m_nested = extract_rust.analyze_rust_source(nested, rel="src/lib.rs")
        self.assertEqual(m_nested["unwrap_tokens"], 2)

        unclosed_cfg = "#[cfg(test)] mod t {\npub fn prod() { a.unwrap(); b.unwrap(); c.unwrap(); }\n"
        m_unc = extract_rust.analyze_rust_source(unclosed_cfg, rel="src/lib.rs")
        self.assertEqual(m_unc["unwrap_tokens"], 3)
        self.assertEqual(m_unc["parse_error"], "unclosed_cfg_test_brace")

        unclosed_cmt = "/* unclosed comment\npub fn prod() { unsafe { a.unwrap(); } }\n"
        m_cmt = extract_rust.analyze_rust_source(unclosed_cmt, rel="src/lib.rs")
        self.assertEqual(m_cmt["unsafe_tokens"], 1)
        self.assertEqual(m_cmt["unwrap_tokens"], 1)
        self.assertEqual(m_cmt["parse_error"], "unclosed_block_comment")

        self.assertFalse(extract_rust._is_test_rust_path("src/foo_test.rs"))
        self.assertFalse(extract_rust._is_test_rust_path("HearthAV/core/crates/foo/src/tests/evil.rs"))
        self.assertTrue(extract_rust._is_test_rust_path("HearthAV/core/crates/foo/tests/integration.rs"))
        self.assertFalse(extract_rust._is_test_rust_path("HearthAV/core/crates/foo/src/tests.rs"))
        self.assertTrue(extract_rust._is_test_rust_path("HearthAV/core/crates/foo/src/tests.rs", is_gated_test=True))

        with tempfile.TemporaryDirectory() as tmp:
            hr = Path(tmp) / "HearthAV"
            src_target = hr / "core" / "crates" / "hearth-demo" / "src" / "target"
            src_target.mkdir(parents=True)
            (hr / "core" / "crates" / "hearth-demo" / "Cargo.toml").write_text('[package]\nname = "hearth-demo"\n')
            (src_target / "mod.rs").write_text("pub fn bad() { unsafe { x.unwrap(); } }\n")
            items, _ = extract_rust.extract_rust_workspace(hr, Path(tmp))
            self.assertEqual(items["hearth-demo"]["unsafe_tokens"], 1)
            self.assertEqual(items["hearth-demo"]["unwrap_tokens"], 1)

    def test_rc03_contracts_field_swap_assert_noop_pack(self) -> None:
        _, native_spec, _ = hearth_contracts.load_specs(REPO_ROOT)

        def _clone_worker(mutate) -> Path:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            root = Path(tmp.name)
            rel_files = {
                s["py_binding"]["module"] for s in native_spec["structs"] if isinstance(s.get("py_binding"), dict)
            } | {
                s["py_struct_binding"]["module"] for s in native_spec["structs"] if isinstance(s.get("py_struct_binding"), dict)
            }
            for rel in rel_files:
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / rel, dst)
            mutate(root)
            return root

        def _swap(root: Path) -> None:
            p = root / "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py"
            txt = p.read_text()
            txt = txt.replace('("landlock_active", ctypes.c_int32),', '("__SWAP_TMP__", ctypes.c_int32),')
            txt = txt.replace('("seccomp_active", ctypes.c_int32),', '("landlock_active", ctypes.c_int32),')
            txt = txt.replace('("__SWAP_TMP__", ctypes.c_int32),', '("seccomp_active", ctypes.c_int32),')
            p.write_text(txt)

        def _use_assert(root: Path) -> None:
            p = root / "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py"
            txt = p.read_text()
            old = 'if ctypes.sizeof(HsConfinementStatus) != 56:\n    raise ImportError(\n        f"HsConfinementStatus ABI mismatch: got {ctypes.sizeof(HsConfinementStatus)}, expected 56"\n    )'
            p.write_text(txt.replace(old, "assert ctypes.sizeof(HsConfinementStatus) == 56"))

        def _use_noop(root: Path) -> None:
            p = root / "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py"
            txt = p.read_text()
            old = 'if ctypes.sizeof(HsConfinementStatus) != 56:\n    raise ImportError(\n        f"HsConfinementStatus ABI mismatch: got {ctypes.sizeof(HsConfinementStatus)}, expected 56"\n    )'
            p.write_text(txt.replace(old, "if ctypes.sizeof(HsConfinementStatus) != 56:\n    pass"))

        def _add_pack(root: Path) -> None:
            p = root / "HearthAV/src/hearthshell/hearthshell_atlas.py"
            txt = p.read_text()
            txt = txt.replace("class _HsAtlasCmdView(ctypes.Structure):\n    _fields_ = [", "class _HsAtlasCmdView(ctypes.Structure):\n    _pack_ = 1\n    _fields_ = [")
            p.write_text(txt)

        for label, mut in (("swap", _swap), ("assert", _use_assert), ("noop", _use_noop), ("pack", _add_pack)):
            with self.subTest(case=label):
                root = _clone_worker(mut)
                with self.assertRaises(hearth_contracts.ContractError):
                    hearth_contracts.check_python_ffi(root, native_spec)

    def test_rc04_python_match_comps_and_nest_eq_5(self) -> None:
        match_src = "def f(x):\n" + "".join(
            f"    match x:\n        case {i} if x > 0:\n            pass\n" for i in range(60)
        )
        m_res = extract_py.analyze_python_source(match_src)
        self.assertGreater(m_res["max_cog_c"], 50)
        self.assertGreater(m_res["total_cc"], 50)

        comp6 = "def f(a):\n    return [[[[[[x for x in a] for x in a] for x in a] for x in a] for x in a] for x in a]\n"
        c_res = extract_py.analyze_python_source(comp6)
        self.assertGreaterEqual(c_res["max_nesting"], 6)

        dict_ifexp = "def f(xs):\n    return {x: " + ("1 if x else (" * 30) + "0" + (")" * 30) + " for x in xs}\n"
        d_res = extract_py.analyze_python_source(dict_ifexp)
        self.assertGreater(d_res["max_cog_c"], 50)

        gen_iter = "def f(xs):\n    return (x for x in (y for y in (z for z in (w for w in (u for u in xs)))))\n"
        g_res = extract_py.analyze_python_source(gen_iter)
        self.assertGreaterEqual(g_res["max_nesting"], 5)

        nest5 = (
            "def f(a, b, c, d, e):\n"
            "    if a:\n        if b:\n            if c:\n                if d:\n                    if e:\n                        return 1\n"
        )
        n5_res = extract_py.analyze_python_source(nest5)
        self.assertEqual(n5_res["max_nesting"], 5)
        self.assertEqual(len(n5_res["deep_nest_fns"]), 1)

    def test_rc05_dynamic_imports_missing_stratum_rust_dag(self) -> None:
        import ast

        src = (
            "import importlib, runpy\n"
            "importlib.import_module('top_a')\n"
            "__import__('top_a')\n"
            "runpy.run_path('top_a.py')\n"
        )
        refs = python_graph.references(ast.parse(src), "src/audit_policy/guard.py", {"top_a.py"}, {}, {"top_a.py": "top_a.py"})
        self.assertEqual(len(refs), 3)
        self.assertTrue(all(r["target"] == "top_a.py" for r in refs))

        manifest = {
            "subsystems": [
                {"id": "low", "stratum": 0, "privilege": "unprivileged-user", "py_modules": ["a"], "rust_crates": ["r_a"], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []},
                {"id": "high", "stratum": 2, "privilege": "unprivileged-user", "py_modules": ["b"], "rust_crates": ["r_b"], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []},
                {"id": "unplaced", "privilege": "unprivileged-user", "py_modules": [], "rust_crates": [], "rust_bins": [], "systemd_units": [], "c_files": [], "subdirs": []},
            ],
            "architecture_budgets": {"forbid_upward_stratum_edges": True, "max_subsystem_scc": 1, "max_rust_scc": 1},
        }
        dsm = dsm_metrics.compute_dsm_report(
            manifest,
            {"a": {"imports": []}, "b": {"imports": []}},
            {"r_a": {"deps": ["r_b"]}, "r_b": {"deps": ["r_a"]}},
        )
        self.assertEqual(dsm["subsystem_python"]["missing_strata"], ["unplaced"])
        self.assertEqual(dsm["rust_workspace"]["max_scc_size"], 2)
        _, errs, _ = fitness_gates.audit_polyglot_fitness(
            manifest, {}, {}, {"c_files": [], "sh_files": []}, dsm, {"privileged_kernel_total_loc": 0},
        )
        self.assertTrue(any("missing" in e.lower() or "stratum" in e.lower() for e in errs))
        self.assertTrue(any("rust workspace scc" in e.lower() for e in errs))

        # With complete strata, Rust upward edge must also fail.
        manifest["subsystems"][2]["stratum"] = 1
        dsm2 = dsm_metrics.compute_dsm_report(
            manifest,
            {"a": {"imports": []}, "b": {"imports": []}},
            {"r_a": {"deps": ["r_b"]}, "r_b": {"deps": []}},
        )
        self.assertEqual(dsm2["rust_workspace"]["upward_stratum_violations_count"], 1)
        _, errs2, _ = fitness_gates.audit_polyglot_fitness(
            manifest, {}, {}, {"c_files": [], "sh_files": []}, dsm2, {"privileged_kernel_total_loc": 0},
        )
        self.assertTrue(any("rust upward stratum" in e.lower() for e in errs2))

    def test_rc06_legacy_bpf_sha_default_root_and_test_bpf(self) -> None:
        manifest = {
            "subsystems": [],
            "architecture_budgets": {
                "legacy_bpf_freeze_caps": {"confinement/lsm/gate.bpf.c": 1110},
                "legacy_bpf_freeze_sha256": {"confinement/lsm/gate.bpf.c": "0" * 64},
            },
        }
        c_bash = {
            "c_files": [{"file": "confinement/lsm/gate.bpf.c", "loc": 1000, "is_bpf": True, "sha256": "1" * 64}],
            "sh_files": [],
        }
        _, errs, _ = fitness_gates.audit_polyglot_fitness(
            manifest, {}, {}, c_bash, {"subsystem_python": {}, "rust_workspace": {}}, {"privileged_kernel_total_loc": 0},
        )
        self.assertTrue(any("content modified" in e for e in errs))

        with tempfile.TemporaryDirectory() as tmp:
            hr = Path(tmp) / "HearthAV"
            bpf_dir = hr / "core" / "bpf"
            bpf_dir.mkdir(parents=True)
            (bpf_dir / "test_evil.bpf.c").write_text('SEC("lsm/file_open")\nint evil_open(void) { return 0; }\n')
            c_met = extract_c_bpf.extract_c_and_bash_metrics(hr, Path(tmp))
            self.assertEqual(c_met["bpf_files"], 1)
            tcb = extract_trust.compute_tcb_loc({"subsystems": []}, {}, {}, c_met)
            self.assertEqual(tcb["privileged_kernel_c_loc"], 2)

        sub_manifest = {
            "subsystems": [{
                "id": "ui", "privilege": "unprivileged-user",
                "py_modules": [], "rust_crates": [], "rust_bins": [],
                "systemd_units": ["system/bad.service"], "c_files": [], "subdirs": [],
            }],
        }
        trust = {"units": [{"unit": "system/bad.service", "flags": ["DEFAULT_UID_CHECK"]}]}
        with tempfile.TemporaryDirectory() as tmp:
            _, c_errs = fitness_gates.audit_classification(sub_manifest, {}, {}, trust, Path(tmp))
            self.assertTrue(any("root/default" in e for e in c_errs))

    def test_rc07_json_nesting_bomb_no_recursion_error(self) -> None:
        bomb = b"[" * 50_000 + b"]" * 50_000
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bomb.json"
            p.write_bytes(bomb)

            cs = cache_store.CacheStore(p, "test-v1", enabled=True)
            self.assertTrue(cs.dropped)

            with self.assertRaises(ValueError):
                shipping_closure.load_shipping_manifest_file(p)

            with self.assertRaises(ValueError):
                manifest_loader._read_json_object(p)

            guard_mod = _load_module_from_path("guard_rc07_test", REPO_ROOT / "HearthAV/src/audit_policy/guard.py")
            with self.assertRaises(ValueError):
                guard_mod._load_shipping_manifest(search_paths=(p,))

            rec_mod = _load_module_from_path("rec_rc07_test", REPO_ROOT / "HearthAV/src/offline_rescue/recovery.py")
            with self.assertRaises(ValueError):
                rec_mod._load_shipping_manifest(search_paths=(p,))

    def test_rc08_ipc_comments_c_char_quote_and_bpf_hooks(self) -> None:
        self.assertNotIn("wall", hearth_contracts._py_string_literals('# "wall"\nx = "wall_REMOVED"\n'))
        self.assertNotIn("wall", hearth_contracts._rust_string_literals('// "wall"\nlet s = "wall_REMOVED";\n'))

        c_src = 'char q = \'"\';\n_Static_assert(sizeof(int) == 4, "int size");\n'
        stripped = hearth_contracts._strip_c_comments_keep_lines(c_src)
        self.assertIn("_Static_assert", stripped)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bpf_dir = root / "HearthAV/core/bpf"
            bpf_dir.mkdir(parents=True)
            (bpf_dir / "rogue.bpf.c").write_text('SEC("lsm/rogue_hook")\nint rogue(void) { return 0; }\n')
            with self.assertRaises(hearth_contracts.ContractError):
                hearth_contracts.check_bpf_hook_coverage(root, {"registered_bpf_hooks": ["HearthAV/core/bpf/other.bpf.c:lsm/file_open"]})

    def test_rc09_cirs_router_dotdot_bulk_and_tier3(self) -> None:
        graph = {"python_modules": {}, "subsystems": []}
        self.assertEqual(cirs_router.route_files(["HearthAV/src/../confinement/lsm/gate.bpf.c"], graph)["tier"], 3)
        self.assertEqual(cirs_router.route_files(["HearthAV/src/../contracts/bpf_abi.json"], graph)["tier"], 3)
        self.assertEqual(cirs_router.route_files(["../../outside.py"], graph)["tier"], 3)
        self.assertEqual(cirs_router.route_files(["HearthAV/core/crates/hearth-abi/src/contracts.rs"], graph)["tier"], 3)
        self.assertEqual(cirs_router.route_files(["HearthAV/tools/arch/fitness_gates.py"], graph)["tier"], 3)
        self.assertEqual(cirs_router.route_files(["HearthAV/system/org.hearthav.authority.policy"], graph)["tier"], 3)
        bulk = [f"HearthAV/src/monitoring/m{i}.py" for i in range(8)]
        self.assertGreaterEqual(cirs_router.route_files(bulk, graph)["tier"], 2)

    def test_rc10_verify_worker_preloads_dead_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            w = Path(tmp) / "worker.py"
            w.write_text(
                "def _preload_hearthshell_modules():\n"
                "    if False:\n"
                "        import fake_mod\n"
                "def _main():\n"
                "    if False:\n"
                "        _preload_hearthshell_modules()\n"
                "    lib.hs_engage_phase2_confinement(1, 1, None)\n"
            )
            errs = shipping_closure.verify_worker_preloads(w, ["fake_mod"])
            self.assertTrue(any("_preload_hearthshell_modules" in e for e in errs))
            self.assertTrue(any("fake_mod" in e for e in errs))

    def test_rc11_rust_const_generic_ufcs_expect(self) -> None:
        body = "\n".join(f"    let _x{i} = {i};" for i in range(340))
        src = f"pub fn big<const N: usize = {{ 1 }}>() {{\n{body}\n    Option::unwrap(x);\n    Result::unwrap(r);\n    y.expect(\"boom\");\n}}\n"
        res = extract_rust.analyze_rust_source(src, rel="src/lib.rs")
        self.assertEqual(len(res["long_functions"]), 1)
        self.assertEqual(res["long_functions"][0]["name"], "big")
        self.assertEqual(res["unwrap_tokens"], 3)

    def test_rc12_extensionless_bash_and_unclosed_c_comment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hr = Path(tmp) / "HearthAV"
            hr.mkdir()
            ext = hr / "helper_script"
            ext.write_text("#!/usr/bin/env bash\n" + "echo hi\n" * 600)
            met = extract_c_bpf.extract_c_and_bash_metrics(hr, Path(tmp))
            self.assertTrue(any(r["file"] == "helper_script" and r["loc"] == 601 for r in met["sh_files"]))

        c_bomb = "/* " + ("x" * 260_000) + " SEC(x)"
        self.assertEqual(list(extract_c_bpf._c_contracts(c_bomb, "rt.c")), [])
        c_met = extract_c_bpf.analyze_c_source(c_bomb, "rt.c")
        self.assertEqual(c_met["parse_error"], "unclosed_block_comment")

    def test_rc13_manifest_loader_nofollow_and_id_regex(self) -> None:
        errs = manifest_loader.validate_manifest_schema({
            "subsystems": [{
                "id": "../evil", "name": "Evil", "privilege": "unprivileged-user",
                "purpose": "x", "py_modules": [], "rust_crates": [], "rust_bins": [],
                "systemd_units": [], "c_files": [], "subdirs": [],
            }],
        })
        self.assertTrue(any("../evil" in e for e in errs))

        with tempfile.TemporaryDirectory() as tmp:
            hr = Path(tmp) / "HearthAV"
            (hr / "docs").mkdir(parents=True)
            real = Path(tmp) / "real.json"
            real.write_text('{"subsystems": []}\n')
            os.symlink(real, hr / "docs" / "subsystems.json")
            with self.assertRaises(ValueError):
                manifest_loader.load_manifest(hr)

    def test_rc14_qualname_and_syntax_error_fail_closed(self) -> None:
        src = "def legacy_fn():\n    return 1\nclass Evil:\n    def legacy_fn(self):\n" + ("        if True:\n            pass\n" * 55)
        res = extract_py.analyze_python_source(src)
        self.assertEqual([f["qualname"] for f in res["high_cog_fns"]], ["Evil.legacy_fn"])

        bad = fitness_gates.evaluate_snippet("def broken(:\n", "py", {"max_py_cog_c": 50})
        self.assertTrue(any("parse error" in e.lower() for e in bad["errors"]))

    def test_rc15_rc_compiler_rejects_comment_stubs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rule in rc_compiler.RC_REGISTRY:
                fp = root / rule["enforcer_file"]
                fp.parent.mkdir(parents=True, exist_ok=True)
                if fp.suffix == ".json":
                    fp.write_text('{"known_divergences": []}\n')
                else:
                    marker = rule.get("symbol", rule.get("needle", "marker"))
                    fp.write_text(f'# {marker} sha256 O_NOFOLLOW verify_worker_preloads check_all audit_research_boundary "exit_code": 0\n')
            rep = rc_compiler.compile_rc_report(root, {"size_budgets": {}, "architecture_health": {}}, {"size_budgets": {"max_py_cog_c": 50, "max_rust_unsafe_tokens": 1, "max_privileged_kernel_loc": 100, "legacy_bpf_freeze_caps": {}}})
            self.assertFalse(rep["all_required_enforced"])
            self.assertGreater(rep["counts"]["failed"], 0)

    def test_rc04_checks_shared_flags_at_both_cache_opens(self) -> None:
        rule = next(r for r in rc_compiler.RC_REGISTRY if r["id"] == "RC-HS1-04")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / rule["enforcer_file"]
            path.parent.mkdir(parents=True)
            safe = (
                "_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK\n"
                "def read_and_hash(src): return os.open(src, _READ_FLAGS)\n"
                "def _read_bounded_regular(cache): return os.open(cache, _READ_FLAGS)\n"
            )
            path.write_text(safe)
            self.assertEqual(rc_compiler._eval_rule(rule, root, {}, {})[0], "enforced")
            for changed in (
                safe.replace("os.O_NOFOLLOW", "0") + "# os.O_NOFOLLOW\n",
                safe.replace("| os.O_NONBLOCK", "& os.O_NONBLOCK"),
                safe.replace("src, _READ_FLAGS", "src, os.O_RDONLY"),
                safe.replace("cache, _READ_FLAGS", "cache, os.O_RDONLY"),
                safe + "_READ_FLAGS = os.O_RDONLY\n",
                safe.replace("os.open", "open"),
            ):
                with self.subTest(source=changed):
                    path.write_text(changed)
                    self.assertEqual(rc_compiler._eval_rule(rule, root, {}, {})[0], "failed")

    def test_rc16_param_count_includes_varargs(self) -> None:
        src = "def f(a, b, c, d, e, f, *args, **kwargs):\n    return 0\n"
        res = extract_py.analyze_python_source(src)
        self.assertEqual(len(res["high_param_fns"]), 1)
        self.assertEqual(res["high_param_fns"][0]["params"], 8)

    def test_rc17_sentinel_bad_arg_exits_zero(self) -> None:
        rc = hearthscale.main(["sentinel", "--window-days", "abc", "--json"])
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
