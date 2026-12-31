# SPDX-License-Identifier: GPL-2.0-only
"""Comprehensive unit, security, and stress tests for HearthAV/tools/arch/."""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
from tools.arch import ANALYZER_VERSION
from tools.arch.cache_store import CacheStore, read_and_hash
from tools.arch.dsm_metrics import (
    compute_dsm_report,
    decoupling_level_drh,
    decoupling_level_undir,
    tarjan_sccs,
)
from tools.arch.extract_c_bpf import analyze_c_source
from tools.arch.extract_py import analyze_python_source, cognitive_and_nesting, cyclomatic
from tools.arch.extract_rust import analyze_rust_source, strip_rust_comments_and_strings
from tools.arch.fitness_gates import audit_polyglot_fitness, evaluate_file_fitness, evaluate_snippet
from tools.arch.manifest_loader import load_manifest, validate_manifest_schema

HEARTH_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = HEARTH_ROOT.parent
GEN_DOCS = HEARTH_ROOT / "tools" / "gen_docs.py"


class TestCampbellCognitiveComplexity(unittest.TestCase):
    def _score(self, src: str) -> tuple[int, int, int]:
        tree = ast.parse(src)
        fn = tree.body[0]
        cog, nest = cognitive_and_nesting(fn)
        return cog, nest, cyclomatic(fn)

    def test_elif_hybrid_and_else_have_no_nesting_penalty(self):
        src = (
            "def f(x):\n"
            "    if x == 1:\n"          # +1 (depth 0 -> nest 1)
            "        return 1\n"
            "    elif x == 2:\n"        # +1 (hybrid)
            "        return 2\n"
            "    elif x == 3:\n"        # +1 (hybrid)
            "        return 3\n"
            "    else:\n"               # +1
            "        return 0\n"
        )
        cog, nest, cc = self._score(src)
        self.assertEqual(cog, 4)
        self.assertEqual(nest, 1)
        self.assertEqual(cc, 4)

    def test_nesting_and_boolean_chains_and_comprehensions(self):
        src = (
            "def g(items, flag):\n"
            "    out = []\n"
            "    for x in items:\n"                 # +1 (d=0 -> n=1)
            "        if x > 0 and flag:\n"          # if: +2 (d=1 -> n=2), BoolOp: +1
            "            try:\n"                    # try: +0
            "                out.append([y for y in range(x) if y % 2])\n"  # comp gen: +3 (d=2 -> n=3), if: +1
            "            except ValueError:\n"      # except: +3 (d=2 -> n=3)
            "                return 1 if x else 2\n"  # IfExp: +4 (d=3 -> n=4)
            "    return out\n"
        )
        cog, nest, _ = self._score(src)
        self.assertEqual(cog, 1 + 2 + 1 + 3 + 1 + 3 + 4)
        self.assertEqual(nest, 4)

    def test_nested_function_increases_depth(self):
        src = (
            "def outer(a):\n"
            "    def inner(b):\n"
            "        if b:\n"      # depth 1 => +2
            "            return 1\n"
            "        return 0\n"
            "    return inner(a)\n"
        )
        cog, nest, _ = self._score(src)
        self.assertEqual(cog, 2)
        self.assertEqual(nest, 2)


class TestRustCommentStringSafeScanner(unittest.TestCase):
    def test_ignores_unsafe_and_braces_in_comments_and_raw_strings(self):
        src = '''
#![forbid(unsafe_code)]
// unsafe { fn fake() { } } .unwrap()
/* nested /* unsafe */ comment { .unwrap() */
pub fn clean() -> &'static str {
    let s = "unsafe fn nope() { } .unwrap()";
    let r = r#"unsafe { /* } */ .unwrap() }"#;
    let c = '{';
    let b = b'}';
    let _ = (s, r, c, b);
    "ok"
}
'''
        metrics = analyze_rust_source(src, rel="HearthAV/core/crates/demo/src/lib.rs")
        self.assertTrue(metrics["forbid_unsafe"])
        self.assertEqual(metrics["unsafe_tokens"], 0)
        self.assertEqual(metrics["unwrap_tokens"], 0)
        self.assertEqual(metrics["long_functions"], [])

    def test_counts_real_unsafe_and_skips_cfg_test_unwrap(self):
        src = '''
pub fn live(x: Option<i32>) -> i32 {
    let _y = unsafe { 1 };
    x.unwrap()
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        let a: Option<i32> = None;
        a.unwrap();
        a.unwrap();
    }
}
'''
        metrics = analyze_rust_source(src, rel="HearthAV/core/crates/demo/src/lib.rs")
        self.assertEqual(metrics["unsafe_tokens"], 1)
        self.assertEqual(metrics["unwrap_tokens"], 1)
        test_file_metrics = analyze_rust_source(src, rel="HearthAV/core/crates/demo/src/tests.rs", is_gated_test=True)
        self.assertEqual(test_file_metrics["unwrap_tokens"], 0)

    def test_long_rust_fn_detected_and_trait_sig_skipped(self):
        body = "\n".join(f"    let v{i} = {i};" for i in range(305))
        src = f"trait T {{\n    fn sig(&self);\n}}\npub fn giant() {{\n{body}\n}}\n"
        metrics = analyze_rust_source(src, rel="HearthAV/core/crates/demo/src/big.rs")
        self.assertEqual(len(metrics["long_functions"]), 1)
        self.assertEqual(metrics["long_functions"][0]["name"], "giant")
        self.assertGreaterEqual(metrics["long_functions"][0]["loc"], 300)

    def test_strip_preserves_newlines_and_handles_lifetimes(self):
        src = "fn f<'a>(x: &'a str) -> &'a str { // unsafe\n    x\n}\n"
        stripped = strip_rust_comments_and_strings(src)
        self.assertEqual(stripped.count("\n"), src.count("\n"))
        self.assertNotIn("unsafe", stripped)
        self.assertIn("fn f", stripped)


class TestPolyglotGatesAndAdvisories(unittest.TestCase):
    def test_c_bpf_freeze_and_bash_loc_gates(self):
        manifest = {
            "subsystems": [{"id": "s0", "privilege": "privileged-kernel", "py_modules": [], "rust_crates": [], "rust_bins": []}],
            "architecture_budgets": {
                "max_c_file_loc": 200,
                "legacy_c_file_caps": {},
                "legacy_bpf_freeze_caps": {"legacy/old.bpf.c": 100},
                "max_sh_file_loc": 150,
                "legacy_sh_file_caps": {},
            },
        }
        c_bash = {
            "c_files": [
                {"file": "native/too_big.c", "loc": 250, "is_bpf": False},
                {"file": "legacy/old.bpf.c", "loc": 101, "is_bpf": True},
            ],
            "c_total_loc": 351,
            "sh_files": [{"file": "install-hearthav.sh", "loc": 180}],
            "sh_total_loc": 180,
        }
        _, errors, _ = audit_polyglot_fitness(manifest, {}, {}, c_bash, {"subsystem_python": {}}, {})
        self.assertTrue(any("too_big.c" in e for e in errors), errors)
        self.assertTrue(any("Frozen legacy BPF file" in e and "old.bpf.c" in e for e in errors), errors)
        self.assertTrue(any("install-hearthav.sh" in e for e in errors), errors)

    def test_meta_goodhart_parameter_and_total_cog_advisories(self):
        src = '"""Module."""\n'
        src += "def wide(a, b, c, d, e, f, g, h):\n    return a\n"
        # Add 260 CogC across 10 small functions to exceed total_cog_c > 250.
        for i in range(10):
            src += f"def helper_{i}(x):\n" + ("    if x:\n        pass\n" * 26)
        res = evaluate_snippet(src, "py", budgets={"max_py_cog_c": 50})
        self.assertEqual(res["errors"], [])
        self.assertTrue(any("exceed 7 parameters" in a for a in res["advisories"]), res["advisories"])
        self.assertTrue(any("total CogC" in a for a in res["advisories"]), res["advisories"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "probe.py"
            p.write_text(src, encoding="utf-8")
            fres = evaluate_file_fitness(p, budgets={"max_py_cog_c": 20})
            self.assertTrue(fres["errors"])
            self.assertEqual(len(fres["sha256"]), 64)

    def test_manifest_split_loader_and_schema_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            hroot = Path(tmp) / "HearthAV"
            sdir = hroot / "docs" / "subsystems"
            sdir.mkdir(parents=True)
            (sdir / "_governance.json").write_text(json.dumps({"schema_version": 1, "size_budgets": {}}), encoding="utf-8")
            (sdir / "alpha.json").write_text(json.dumps({
                "id": "alpha", "name": "Alpha", "privilege": "unprivileged-user",
                "purpose": "Test", "py_modules": [], "rust_crates": [], "rust_bins": [],
                "systemd_units": [], "c_files": [], "subdirs": [], "stratum": 0,
            }), encoding="utf-8")
            loaded = load_manifest(hroot)
            self.assertEqual([s["id"] for s in loaded["subsystems"]], ["alpha"])
            self.assertEqual(validate_manifest_schema(loaded), [])

            # Fallback to monolithic subsystems.json when dir absent
            hroot2 = Path(tmp) / "HearthAV2"
            (hroot2 / "docs").mkdir(parents=True)
            (hroot2 / "docs" / "subsystems.json").write_text(json.dumps(loaded), encoding="utf-8")
            self.assertEqual(load_manifest(hroot2), loaded)


class TestDirectedDRHAndUpwardStrata(unittest.TestCase):
    def test_drh_rewards_layered_dag_and_penalizes_upward_edges_and_cycles(self):
        # Clean 2-layer star: 5 leaves in layer 1 depend downward on hub in layer 0.
        clean_adj = {"hub": set(), **{f"leaf{i}": {"hub"} for i in range(5)}}
        strata = {"hub": 0, **{f"leaf{i}": 1 for i in range(5)}}
        drh_clean = decoupling_level_drh(clean_adj, strata_map=strata)
        self.assertEqual(drh_clean["upward_edges"], 0)
        self.assertGreaterEqual(drh_clean["dl_drh"], 0.65)

        # Add an upward violation: hub -> leaf0
        up_adj = {k: set(v) for k, v in clean_adj.items()}
        up_adj["hub"].add("leaf0")
        drh_up = decoupling_level_drh(up_adj, strata_map=strata)
        self.assertEqual(drh_up["upward_edges"], 1)
        self.assertLess(drh_up["dl_drh"], drh_clean["dl_drh"])

        # Transitive chain must NOT saturate at 1 - 1/N (Mo et al. ICSE 2016)
        chain_adj = {f"c{i}": ({f"c{i + 1}"} if i < 9 else set()) for i in range(10)}
        drh_chain = decoupling_level_drh(chain_adj)
        self.assertLessEqual(drh_chain["dl_drh"], 0.55)
        indep_adj = {f"i{i}": set() for i in range(10)}
        self.assertGreaterEqual(decoupling_level_drh(indep_adj)["dl_drh"], 0.85)

        # Giant cycle collapses DL_DRH to 0.0
        cyc_adj = {f"n{i}": {f"n{(i + 1) % 6}"} for i in range(6)}
        self.assertEqual(len(tarjan_sccs(cyc_adj)), 1)
        self.assertEqual(decoupling_level_drh(cyc_adj)["dl_drh"], 0.0)
        # Verify exp1 DL_undir stays callable and bounded
        self.assertGreaterEqual(decoupling_level_undir(clean_adj)["dl_mo_2016"], 0.0)

    def test_compute_dsm_report_detects_upward_stratum_violations(self):
        manifest = {
            "subsystems": [
                {"id": "base", "stratum": 0, "py_modules": ["b_mod"]},
                {"id": "top", "stratum": 1, "py_modules": ["t_mod"]},
            ]
        }
        py_mods = {
            "b_mod": {"imports": ["t_mod"]},
            "t_mod": {"imports": []},
        }
        report = compute_dsm_report(manifest, py_mods, {})
        self.assertEqual(report["subsystem_python"]["upward_stratum_violations_count"], 1)


class TestCacheSecurityAndParity(unittest.TestCase):
    def test_short_regular_reads_include_the_entire_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.py"
            data = b"fixture input\n"
            path.write_bytes(data)
            read = os.read
            with patch.object(os, "read", side_effect=lambda fd, size: read(fd, min(size, 3))):
                self.assertEqual(read_and_hash(path), (data, len(data), hashlib.sha256(data).hexdigest()))

    def test_fifo_is_rejected_before_reading_or_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "input"
            os.mkfifo(fifo)
            real_open = os.open

            def checked_open(path, flags):
                self.assertTrue(flags & os.O_NONBLOCK)
                return real_open(path, flags)

            with patch.object(os, "open", side_effect=checked_open):
                self.assertTrue(CacheStore(fifo, ANALYZER_VERSION).dropped)
                with self.assertRaisesRegex(OSError, "Not a regular file"):
                    read_and_hash(fifo)

    def test_same_mtime_same_size_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            target = tdir / "sample.py"
            cpath = tdir / "cache.json"
            original = b"x = 1234\n"
            tampered = b"x = 9999\n"
            self.assertEqual(len(original), len(tampered))
            target.write_bytes(original)
            st = target.stat()

            store = CacheStore(cpath, ANALYZER_VERSION, enabled=True)
            _, sz, dig = read_and_hash(target)
            store.put("py_mod:sample.py", sz, dig, {"val": 1234})
            self.assertTrue(store.save())

            # Tamper with exact same byte length AND restore exact same mtime_ns (H9b).
            target.write_bytes(tampered)
            os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(target.stat().st_size, len(original))
            self.assertEqual(target.stat().st_mtime_ns, st.st_mtime_ns)

            reloaded = CacheStore(cpath, ANALYZER_VERSION, enabled=True)
            _, sz2, dig2 = read_and_hash(target)
            self.assertIsNone(reloaded.get("py_mod:sample.py", sz2, dig2))

    def test_symlink_corrupt_and_version_mismatch_caches_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            real = tdir / "real.json"
            real.write_text(json.dumps({"schema_version": 1, "analyzer_version": ANALYZER_VERSION, "entries": {}}), encoding="utf-8")
            sym = tdir / "sym.json"
            sym.symlink_to(real)
            s_sym = CacheStore(sym, ANALYZER_VERSION, enabled=True)
            self.assertTrue(s_sym.dropped)
            self.assertEqual(s_sym.entries, {})

            corrupt = tdir / "corrupt.json"
            corrupt.write_text("{not-json", encoding="utf-8")
            s_cor = CacheStore(corrupt, ANALYZER_VERSION, enabled=True)
            self.assertTrue(s_cor.dropped)

            wrong_ver = tdir / "ver.json"
            wrong_ver.write_text(json.dumps({"schema_version": 1, "analyzer_version": "old-ver", "entries": {}}), encoding="utf-8")
            s_ver = CacheStore(wrong_ver, ANALYZER_VERSION, enabled=True)
            self.assertTrue(s_ver.dropped)

    @unittest.skipUnless((HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json").is_file(), "Requires generated graph")
    def test_cold_vs_warm_sha256_parity_and_warm_latency(self):
        with tempfile.TemporaryDirectory() as tmp:
            cpath = Path(tmp) / "test_arch_cache.json"
            base = [sys.executable, "-IB", str(GEN_DOCS), "--check", "--cache-path", str(cpath)]
            gbytes = (HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json").read_bytes()
            sha_expected = hashlib.sha256(gbytes).hexdigest()

            r_cold = subprocess.run(base + ["--no-cache"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(r_cold.returncode, 0, r_cold.stderr)
            self.assertEqual(hashlib.sha256((HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json").read_bytes()).hexdigest(), sha_expected)

            # Populate cache
            r_fill = subprocess.run(base, cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(r_fill.returncode, 0, r_fill.stderr)
            self.assertTrue(cpath.is_file())

            # Warm check must be <= 500 ms
            times = []
            for _ in range(3):
                t0 = time.perf_counter()
                rw = subprocess.run(base, cwd=REPO_ROOT, capture_output=True, text=True, timeout=30)
                times.append((time.perf_counter() - t0) * 1000)
                self.assertEqual(rw.returncode, 0, rw.stderr)
            self.assertLessEqual(sorted(times)[1], 500.0, f"Warm latency too slow: {times} ms")


class TestStressBombs256KiB(unittest.TestCase):
    def test_python_256kib_parser_bombs(self):
        bombs = [
            ("if a:\n" * 40000)[:262144],
            ("(" * 130000 + "1" + ")" * 130000),
            ("a and " * 43690 + "b")[:262144],
        ]
        for idx, bomb in enumerate(bombs):
            t0 = time.perf_counter()
            res = analyze_python_source(bomb, filename=f"bomb_{idx}.py")
            dt_ms = (time.perf_counter() - t0) * 1000
            self.assertIsInstance(res, dict)
            self.assertLess(dt_ms, 250.0, f"Python bomb {idx} took {dt_ms:.1f} ms")

    def test_rust_and_c_256kib_bombs(self):
        rs_bomb = ("/* " + "unsafe " * 5 + "*/ fn a() { " * 2)[:262144]
        rs_bomb = (rs_bomb * (262144 // max(1, len(rs_bomb)) + 1))[:262144]
        t0 = time.perf_counter()
        rs_res = analyze_rust_source(rs_bomb, rel="bomb.rs")
        dt_rs = (time.perf_counter() - t0) * 1000
        self.assertIsInstance(rs_res, dict)
        self.assertLess(dt_rs, 250.0, f"Rust bomb took {dt_rs:.1f} ms")

        c_bomb = ("SEC(\"lsm/x\") int f() { return 0; }\n" * 8000)[:262144]
        t0 = time.perf_counter()
        c_res = analyze_c_source(c_bomb, rel="bomb.bpf.c")
        dt_c = (time.perf_counter() - t0) * 1000
        self.assertGreater(c_res["sec_hooks"], 0)
        self.assertLess(dt_c, 250.0, f"C bomb took {dt_c:.1f} ms")


if __name__ == "__main__":
    unittest.main()
