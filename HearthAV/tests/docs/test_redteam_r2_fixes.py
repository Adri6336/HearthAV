# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests closing all Red-Team Round 2 findings (RC2-01..RC2-11)."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_DIR = REPO_ROOT / "HearthAV" / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from arch import (
    cache_store,
    extract_py,
    extract_rust,
    manifest_loader,
    shipping_closure,
)
import hearth_contracts
import python_graph


class TestRedTeamR2Fixes(unittest.TestCase):
    """Focused unit tests verifying every RC2-01..RC2-11 root-cause fix."""

    def test_rc2_01_rust_unclosed_generic_256k_linear(self) -> None:
        bomb = "fn g< " * 43_000  # 258 KiB
        t0 = time.perf_counter()
        res = extract_rust.analyze_rust_source(bomb, rel="src/lib.rs")
        dt_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(dt_ms, 250.0, f"fn g< bomb took {dt_ms:.1f} ms")
        self.assertEqual(res["long_functions"], [])

    def test_rc2_01_inclusive_span_preserves_other_metrics(self) -> None:
        for size in (299, 300):
            with self.subTest(lines=size):
                source = "fn f() {\n    unsafe { item.unwrap() }\n" + "\n" * (size - 3) + "}"
                result = extract_rust.analyze_rust_source(source, rel="src/lib.rs")
                self.assertEqual(result["loc"], size)
                self.assertEqual(result["unsafe_tokens"], 1)
                self.assertEqual(result["unwrap_tokens"], 1)
                spans = [{"file": "src/lib.rs", "name": "f", "line": 1, "end_line": 300, "loc": 300}]
                self.assertEqual(result["long_functions"], spans if size == 300 else [])

    def test_rc2_01_find_long_body_after_incomplete_generics(self) -> None:
        # Retain coverage of the declaration scanner on input that can contain a long body.
        source = "fn g< " * 43_000 + "\nfn retained() {" + "\n" * 299 + "}"
        result = extract_rust.analyze_rust_source(source, rel="src/lib.rs")
        self.assertEqual(result["long_functions"], [
            {"file": "src/lib.rs", "name": "retained", "line": 2, "end_line": 301, "loc": 300}
        ])

    def test_rc2_02_bpf_hook_coverage_recursive_subdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "HearthAV/core/bpf/sub"
            sub.mkdir(parents=True)
            (sub / "rogue.bpf.c").write_text('SEC("lsm/file_open")\nint r2_rogue(void *c) { return 0; }\n')
            with self.assertRaises(hearth_contracts.ContractError):
                hearth_contracts.check_bpf_hook_coverage(
                    root, {"registered_bpf_hooks": ["HearthAV/core/bpf/other.bpf.c:lsm/file_open"]}
                )

    def test_rc2_03_bpf_hook_coverage_string_comment_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bpf_dir = root / "HearthAV/core/bpf"
            bpf_dir.mkdir(parents=True)
            (bpf_dir / "masked.bpf.c").write_text(
                'const char *a = "/*";\n'
                'SEC("lsm/file_open")\n'
                'int r2_masked(void *c) { return 0; }\n'
                'const char *b = "*/";\n'
            )
            with self.assertRaises(hearth_contracts.ContractError):
                hearth_contracts.check_bpf_hook_coverage(
                    root, {"registered_bpf_hooks": ["HearthAV/core/bpf/other.bpf.c:lsm/file_open"]}
                )

    def test_rc2_04_verify_worker_preloads_rejects_loops_with_match(self) -> None:
        snippets = [
            "for _ in ():\n        _preload_hearthshell_modules()",
            "while False:\n        _preload_hearthshell_modules()",
            "with ctx():\n        _preload_hearthshell_modules()",
            "match 0:\n        case 1:\n            _preload_hearthshell_modules()",
        ]
        for stmt in snippets:
            with self.subTest(stmt=stmt):
                with tempfile.TemporaryDirectory() as tmp:
                    w = Path(tmp) / "worker.py"
                    w.write_text(
                        "def _preload_hearthshell_modules():\n"
                        "    import fake_mod\n"
                        "def _main():\n"
                        f"    {stmt}\n"
                        "    lib.hs_engage_phase2_confinement(1, 1, None)\n"
                    )
                    errs = shipping_closure.verify_worker_preloads(w, ["fake_mod"])
                    self.assertTrue(any("_preload_hearthshell_modules" in e for e in errs))

    def test_rc2_05_oblique_dynamic_import_smuggling(self) -> None:
        src = (
            "import importlib\n"
            "im = importlib.import_module\n"
            "im('top_a')\n"
            "getattr(__builtins__, '__import__')('top_a')\n"
            "exec('import top_a')\n"
            "eval(\"__import__('top_a')\")\n"
        )
        refs = python_graph.references(
            ast.parse(src),
            "src/audit_policy/guard.py",
            {"top_a.py"},
            {},
            {"top_a.py": "top_a.py"},
        )
        self.assertEqual(len(refs), 4)
        self.assertTrue(all(r["target"] == "top_a.py" for r in refs))

        src_from = "from importlib import import_module as im2\nim2('top_a')\n"
        refs2 = python_graph.references(
            ast.parse(src_from),
            "src/audit_policy/guard.py",
            {"top_a.py"},
            {},
            {"top_a.py": "top_a.py"},
        )
        self.assertEqual(len(refs2), 1)
        self.assertEqual(refs2[0]["target"], "top_a.py")

    def test_rc2_06_bare_tests_rs_requires_cfg_test_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hr = Path(tmp) / "HearthAV"
            c_src = hr / "core/crates/hearth-demo/src"
            c_src.mkdir(parents=True)
            (hr / "core/crates/hearth-demo/Cargo.toml").write_text('[package]\nname = "hearth-demo"\n')
            (c_src / "lib.rs").write_text("mod tests;\n")
            (c_src / "tests.rs").write_text("pub fn prod() { x.unwrap(); }\n")
            items, _ = extract_rust.extract_rust_workspace(hr, Path(tmp))
            self.assertEqual(items["hearth-demo"]["unwrap_tokens"], 1)

            # Gating with #[cfg(test)] mod tests; properly excludes tests.rs.
            (c_src / "lib.rs").write_text("#[cfg(test)]\nmod tests;\n")
            items2, _ = extract_rust.extract_rust_workspace(hr, Path(tmp))
            self.assertEqual(items2["hearth-demo"]["unwrap_tokens"], 0)

    def test_rc2_07_rust_where_clause_braces_and_unwrap_or_else_panic(self) -> None:
        body = "\n".join(f"    let _v{i} = {i};" for i in range(340))
        src = (
            "pub fn hs_r2_where<T>() where T: Trait<{ 1 }> {\n"
            f"{body}\n"
            '    o.unwrap_or_else(|_| panic!("boom"));\n'
            "}\n"
        )
        res = extract_rust.analyze_rust_source(src, rel="src/lib.rs")
        self.assertEqual(len(res["long_functions"]), 1)
        self.assertEqual(res["long_functions"][0]["name"], "hs_r2_where")
        self.assertEqual(res["unwrap_tokens"], 1)

    def test_rc2_08_manifest_trailing_newline_and_symlinked_parent(self) -> None:
        errs = manifest_loader.validate_manifest_schema({
            "subsystems": [{
                "id": "valid_id\n", "name": "Bad", "privilege": "unprivileged-user",
                "purpose": "x", "py_modules": [], "rust_crates": [], "rust_bins": [],
                "systemd_units": [], "c_files": [], "subdirs": [],
            }],
        })
        self.assertTrue(any("id" in e for e in errs))

        with tempfile.TemporaryDirectory() as tmp:
            hr = Path(tmp) / "HearthAV"
            ext = Path(tmp) / "ext"
            ext.mkdir()
            (ext / "subsystems.json").write_text('{"subsystems": []}\n')
            hr.mkdir()
            os.symlink(ext, hr / "docs")
            with self.assertRaises(ValueError):
                manifest_loader.load_manifest(hr)

    def test_rc2_09_rust_dead_const_string_ignored(self) -> None:
        dead = '#[allow(dead_code)]\nconst _R2_DEAD: &str = "wall";\n'
        self.assertNotIn("wall", hearth_contracts._rust_string_literals(dead))
        self.assertNotIn("wall", hearth_contracts._rust_json_key_literals(dead))
        live = 'let v = json!({"wall": true});\n'
        self.assertIn("wall", hearth_contracts._rust_json_key_literals(live))

    def test_rc2_10_rust_cfg_all_test_benign_twin(self) -> None:
        src = (
            "#[cfg(all(test, unix))]\n"
            "mod unix_tests {\n"
            "    #[test]\n"
            "    fn ok() { Some(9).unwrap(); }\n"
            "}\n"
            "#[cfg(not(test))]\n"
            "pub fn prod() { x.unwrap(); }\n"
        )
        res = extract_rust.analyze_rust_source(src, rel="src/lib.rs")
        self.assertEqual(res["unwrap_tokens"], 1)

    def test_rc2_11_spaced_json_bomb_and_redefined_class_qualname(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "spaced.json"
            p.write_bytes(b"[ " * 1000 + b"]" * 1000)
            cs = cache_store.CacheStore(p, "test-v1", enabled=True)
            self.assertTrue(cs.dropped)

        dup_src = (
            "class Dup:\n"
            "    def m(self):\n"
            "        if True:\n            if True:\n                if True:\n                    if True:\n                        if True:\n                            pass\n"
            "class Dup:\n"
            "    def m(self):\n"
            "        if True:\n            if True:\n                if True:\n                    if True:\n                        if True:\n                            pass\n"
        )
        res = extract_py.analyze_python_source(dup_src)
        qnames = [f["qualname"] for f in res["deep_nest_fns"]]
        self.assertEqual(len(qnames), 2)
        self.assertEqual(len(set(qnames)), 2)


if __name__ == "__main__":
    unittest.main()
