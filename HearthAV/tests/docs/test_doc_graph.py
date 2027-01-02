# SPDX-License-Identifier: GPL-2.0-only
"""Fixtures for the static change-impact index and its ownership gate."""
import ast
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
from tools import gen_docs
from tools import python_graph as graph
from tools.arch import (ANALYZER_VERSION, cache_store, cached_graph, extract_c_bpf, extract_trust,
                        fitness_gates, render_docs)
from tools.arch.cache_store import CacheStore


class PythonGraph(unittest.TestCase):
    def test_remove_inactive_unit_ipc_and_symbol_keys_without_evicting_other_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            root = repo / "HearthAV"
            for name in ("guard.py", "core/crates/hearth-ipc/src/lib.rs",
                         "core/bins/hearthd/src/service.rs", "core/bins/hearthd/src/gate.rs"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).touch()
            cache_path = repo / "cache.json"
            cache = CacheStore(cache_path, ANALYZER_VERSION)
            cache.put("other:unchanged", 0, "0" * 64, {"ok": True})
            cache.save()

            def collect(name):
                cache = CacheStore(cache_path, ANALYZER_VERSION)
                flow = [{"step": "entry", "code": [f"{name}.entry"], "tests": []}] if name else []
                manifest = {"audit_flows": {"inspection": flow}}
                extract_trust.extract_trust_boundaries(root, repo, cache)
                extract_c_bpf.extract_abi_bpf_ipc(root, repo, cache)
                cached_graph.cached_audit_flows(root, manifest, graph, cache)
                cache.save()
                entries = CacheStore(cache_path, ANALYZER_VERSION).entries
                self.assertIn("other:unchanged", entries)
                self.assertIn("trust:user_units", entries)
                self.assertIn("ipc:Self::bind:HearthAV/core/crates/hearth-ipc/src/lib.rs", entries)
                return {key for key in entries if key.startswith(("py_sym:", "unit:", "ipc:"))
                        and ("first" in key or "second" in key)}

            paths = ("{}.py", "{}.service", "core/bins/hearthd/src/{}.rs")
            for pattern in paths:
                (root / pattern.format("first")).touch()
            (root / "first.py").write_text("def entry(): pass\n")
            for name in ("first", "second"):
                if name == "second":
                    for pattern in paths:
                        (root / pattern.format("first")).rename(root / pattern.format("second"))
                expected = {f"unit:{name}.service", f"py_sym:{name}.py",
                            f"ipc:ipc::connect:HearthAV/core/bins/hearthd/src/{name}.rs"}
                self.assertEqual(collect(name), expected)
                self.assertEqual(collect(name), expected)
            for pattern in paths:
                (root / pattern.format("second")).unlink()
            self.assertEqual(collect(None), set())

    def test_one_source_walk_per_check_with_independent_markdown_scope(self):
        manifest = {"subsystems": [
            dict(id="main", subdirs=["pkg"], py_modules=["guard"], rust_crates=[], rust_bins=[]),
            dict(id="child", subdirs=["pkg/a"], py_modules=[], rust_crates=[], rust_bins=[]),
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            root = repo / "HearthAV"
            for name in ("pkg/a", "pkg/b", "docs", "pkg/target", "__pycache__"):
                (root / name).mkdir(parents=True)
            (root / "guard.py").write_text("")
            (root / "pkg/main.service").write_text("[Service]\nExecStart=/bin/true\n")
            (root / "pkg/channel.h").write_text("/* sample */\n")
            for name in ("core/crates/hearth-ipc/src/lib.rs", "core/bins/hearthd/src/service.rs",
                         "core/bins/hearthd/src/gate.rs"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).touch()
            for name in ("docs", "pkg/target", "__pycache__"):
                (root / name / "other.service").touch()
                (root / name / "other.py").touch()
                (root / name / "guide.md").write_text("[note](missing)")
            (root / "pkg/link").symlink_to(root / "docs", target_is_directory=True)

            def check():
                cache = CacheStore(repo / "cache.json", ANALYZER_VERSION)
                with patch.object(cache_store.os, "walk", wraps=cache_store.os.walk) as walk:
                    trust = extract_trust.extract_trust_boundaries(root, repo, cache)
                    extract_c_bpf.extract_abi_bpf_ipc(root, repo, cache)
                    sources = cached_graph.cached_source_index(root, manifest, {}, graph, cache)
                    stats = extract_c_bpf.extract_c_and_bash_metrics(root, repo, cache)
                    refs = fitness_gates.audit_research_boundary(manifest, root, repo, cache)
                    walk.assert_called_once_with(root)
                self.assertEqual([u["unit"] for u in trust["units"]], ["pkg/main.service"])
                self.assertEqual([f["file"] for f in stats["c_files"]], ["pkg/channel.h"])
                self.assertEqual(refs[0], [])
                self.assertEqual(len(refs[1]), 1, refs[1])
                self.assertIn("Forbidden symlink in HearthAV/: HearthAV/pkg/link", refs[1][0])
                self.assertEqual(sources, graph.source_index(root, manifest, {}))
                count, broken = fitness_gates.audit_markdown_links(root, repo, cache)
                self.assertEqual(count, 2)
                self.assertEqual({f for f, _ in broken},
                                 {"HearthAV/docs/guide.md", "HearthAV/__pycache__/guide.md"})
                cache.save()
                return {name: row["owner"] for name, row in sources.items()}

            self.assertEqual(check(), {"guard.py": "main"})
            first = root / "pkg/a/one.py"
            second = root / "pkg/a/two.py"
            first.touch()
            second.touch()
            self.assertEqual(check(), {"guard.py": "main", "pkg/a/one.py": "child", "pkg/a/two.py": "child"})
            first.rename(root / "pkg/b/one.py")
            second.unlink()
            self.assertEqual(check(), {"guard.py": "main", "pkg/b/one.py": "main"})

    def test_source_inventory_is_per_root_and_uncached_discovery_is_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            first, second = repo / "a", repo / "b"
            for folder in (first, second):
                folder.mkdir()
                (folder / "unit").touch()
            cache = CacheStore(repo / "cache.json", ANALYZER_VERSION)
            for folder in (first, second):
                self.assertEqual(cache_store.source_directories(folder, cache), ((folder, ("unit",)),))
            cold = CacheStore(None, ANALYZER_VERSION, enabled=False)
            self.assertEqual(cache_store.source_directories(first, cold), ((first, ("unit",)),))
            (first / "unit").rename(first / "new")
            self.assertEqual(cache_store.source_directories(first, cold), ((first, ("new",)),))

    def test_service_links_match_whole_absolute_arguments_once_in_unit_order(self):
        shipments = {"tool.py": {"desktop": "/opt/tool", "setup": "/opt/tool", "portable": "tool"}}
        trust = {"units": [
            {"unit": "z.service", "exec": "/bin/run /opt/tool", "exec_pre": ["/opt/tool"]},
            {"unit": "a.service", "exec": "/bin/run", "exec_pre": ["/bin/run\t/opt/tool"]},
            {"unit": "sub.service", "exec": "/opt/toolkit --config=/opt/tool", "exec_pre": []},
            {"unit": "rel.service", "exec": "tool", "exec_pre": []},
        ]}
        output = render_docs.render_subsystem_map({"subsystems": []}, {}, {}, shipments, trust, Path(), Path())
        self.assertEqual(output.splitlines()[-1].split(" | ")[-1],
                         "[`z.service`](../../z.service), [`a.service`](../../a.service) |")

    def test_reference_walk_preserves_import_context_and_alias_order(self):
        src = """import importlib as il
import builtins as bi
from importlib import import_module as direct
alias = il.import_module
copy = alias
read = getattr(bi, "__import__")
def outer():
    try:
        if typing.TYPE_CHECKING:
            import first
    except ImportError:
        import second
    match value:
        case True:
            import third
copy("first"); direct("second"); read("third")
exec("from importlib import import_module as get; get('fourth')")
runpy.run_path("entry.py")
il.util.spec_from_file_location("example", "example.py")
"""
        tree = ast.parse(src)
        sites, _ = graph._reference_sites(tree)
        self.assertEqual(sites, [n for n in ast.walk(tree) if isinstance(
            n, (ast.Import, ast.ImportFrom, ast.Assign, ast.Call))])
        paths = {n + ".py" for n in ("first", "second", "third", "fourth", "entry", "example")}
        refs = graph.references(tree, "module.py", paths, {})
        self.assertEqual([(r["line"], r["kind"], r["target"]) for r in refs], [
            (10, "type", "first.py"), (12, "deferred", "second.py"), (15, "deferred", "third.py"),
            (16, "dynamic", "first.py"), (16, "dynamic", "second.py"), (16, "dynamic", "third.py"),
            (17, "dynamic", "fourth.py"), (18, "runpy", "entry.py"), (19, "loader", "example.py"),
        ])

    def test_unrelated_assignments_and_calls_are_not_import_aliases(self):
        src = """from importlib import import_module as get
shadow = unrelated.import_module
other = getattr(obj, "__import__")
bound = container.get
shadow("one"); other("one"); bound("one")
print(get("two")); getattr(builtins, "__import__")("three")
"""
        refs = graph.references(ast.parse(src), "module.py", {"one.py", "two.py", "three.py"}, {})
        # The outer call to getattr's result is visited before the nested get call.
        self.assertEqual([r["target"] for r in refs], ["three.py", "two.py"])

    def test_warm_sibling_groups_follow_edition_order_and_destination_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "pkg"
            folder.mkdir()
            for name in ("one", "two", "reverse"):
                (folder / f"{name}.py").write_text("import staged_alias\n")
            for name in ("left", "right"):
                (folder / f"{name}.py").write_text("# inert\n")

            manifest = {"subsystems": [dict(id="fixture", subdirs=["pkg"], py_modules=[],
                                            rust_crates=[], rust_bins=[])]}
            shipments = {
                "pkg/one.py": {"A": "usr/one.py", "B": "opt/one.py"},
                "pkg/two.py": {"A": "usr/two.py", "B": "opt/two.py"},
                "pkg/reverse.py": {"B": "opt/reverse.py", "A": "usr/reverse.py"},
                "pkg/left.py": {"A": "usr/staged_alias.py"},
                "pkg/right.py": {"B": "opt/staged_alias.py"},
            }

            def build():
                cache = CacheStore(root / "cache.json", ANALYZER_VERSION)
                result = cached_graph.cached_source_index(root, manifest, shipments, graph, cache)
                cache.save()
                return result

            initial = graph.source_index(root, manifest, shipments)
            self.assertEqual(build(), initial)
            with patch.object(graph, "references", side_effect=AssertionError("unexpected reparse")):
                self.assertEqual(build(), initial)
            for name, target in (("one", "right"), ("two", "right"), ("reverse", "left")):
                self.assertEqual(initial[f"pkg/{name}.py"]["references"][0]["target"], f"pkg/{target}.py")
            # Identical input bytes, different peers at installation.
            shipments["pkg/right.py"]["B"] = "elsewhere/staged_alias.py"
            changed = build()
            self.assertEqual(changed, graph.source_index(root, manifest, shipments))
            self.assertEqual(changed["pkg/one.py"]["references"][0]["target"], "pkg/left.py")

    def test_warm_links_keep_directory_and_multiplicity_and_recheck_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "HearthAV"
            for name in ("a", "b"):
                folder = docs / name
                folder.mkdir(parents=True)
                (folder / "index.md").write_text("[first](note) [second](note#section)")
            target = docs / "a/note"
            target.touch()

            def check():
                cache = CacheStore(root / "cache.json", ANALYZER_VERSION)
                result = fitness_gates.audit_markdown_links(docs, root, cache)
                cache.save()
                return result

            self.assertEqual(check(), (4, [("HearthAV/b/index.md", "note")] * 2))
            target.rename(docs / "b/note")
            self.assertEqual(check(), (4, [("HearthAV/a/index.md", "note")] * 2))
            target.touch()
            self.assertEqual(check(), (4, []))

    def test_contract_cache_hashes_the_checker_before_deferred_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            product = root / "HearthAV"
            (product / "contracts").mkdir(parents=True)
            (product / "tools").mkdir()
            tool = product / "tools/hearth_contracts.py"
            tool.write_text("# change 1")
            with patch.object(gen_docs, "HEARTH_ROOT", product), patch.object(gen_docs, "REPO_ROOT", root):
                def check():
                    cache = CacheStore(root / "cache.json", ANALYZER_VERSION)
                    self.assertEqual(gen_docs._check_contracts_cached(cache), [])
                    cache.save()

                checker = Mock()
                checker.check_all.return_value = {"c_verified": True}
                with patch.dict(sys.modules, hearth_contracts=checker):
                    check()
                with patch.dict(sys.modules, hearth_contracts=None):
                    check()
                tool.write_text("# change 2")
                with patch.dict(sys.modules, hearth_contracts=checker):
                    check()
                self.assertEqual(checker.check_all.call_count, 2)

    def test_research_rows_and_errors_are_independent_of_directory_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            root = repo / "HearthAV"
            folders = []
            for name in ("z", "a"):
                folder = root / name
                folder.mkdir(parents=True)
                (folder / "example.py").write_text("# research" + "/two\n# research" + "/one\n")
                folders.append((folder, ("example.py",)))
            results = []
            for order in (folders, folders[::-1]):
                with patch.object(fitness_gates, "source_directories", return_value=order):
                    results.append(fitness_gates.audit_research_boundary({"subsystems": []}, root, repo))
            self.assertEqual(*results)
            rows, errors = results[0]
            self.assertEqual(len(errors), 4)
            self.assertEqual([(r["source"], r["target"]) for r in rows],
                             [(f"HearthAV/{d}/example.py", "research" + "/" + label)
                              for d in ("a", "z") for label in ("one", "two")])

    def test_extensionless_scripts_need_owners_and_research_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "HearthAV"
            root.mkdir()
            script = root / "launch"
            script.write_text("#!/usr/bin/env python3\nimport sys\n# research" + "/fixture\n")
            with self.assertRaisesRegex(ValueError, "entrypoint launch"):
                graph.python_paths(root, {})
            self.assertEqual(graph.python_paths(root, {"launch"}), ["launch"])
            manifest = {"subsystems": [{"py_entrypoints": ["launch"]}]}
            with patch.object(gen_docs, "HEARTH_ROOT", root), patch.object(gen_docs, "REPO_ROOT", root.parent):
                found, errors = gen_docs.audit_research_boundary(manifest)
            self.assertEqual(found[0]["source"], "HearthAV/launch")
            self.assertEqual(len(errors), 1)
            script.write_text("#!/bin/sh\n")
            with self.assertRaisesRegex(ValueError, "Missing Python entrypoints"):
                graph.python_paths(root, {"launch"})
            stale_manifest = {
                "subsystems": [{"py_entrypoints": []}],
                "allowlisted_research_refs": [
                    {"source": "HearthAV/gone.py", "target": "research" + "/unused", "reason": "stale"}
                ],
            }
            with patch.object(gen_docs, "HEARTH_ROOT", root), patch.object(gen_docs, "REPO_ROOT", root.parent):
                _, stale_errors = gen_docs.audit_research_boundary(stale_manifest)
            self.assertTrue(any("Stale allowlisted_research_refs" in e for e in stale_errors), stale_errors)

    def test_vm_helpers_count_as_test_launchers(self):
        tree = ast.parse('subprocess.run([sys.executable, ROOT / "hearthav"])')
        self.assertEqual(graph.references(tree, "vm/lifecycle.py", {"hearthav"}, {}),
                         [{"target": "hearthav", "kind": "subprocess", "line": 1}])

    def test_stale_workflow_symbol_fails(self):
        fixture = {"audit_flows": {"demo": [
            {"step": "Scan", "code": ["scanner.inspect_file"], "tests": ["test_response.Gone.test_missing"]}
        ]}}
        with self.assertRaisesRegex(ValueError, "Gone.test_missing"):
            graph.audit_flows(Path(__file__).resolve().parents[2], fixture)

    def test_import_context_and_qualified_paths(self):
        paths = {"pkg/helper.py", "helper.py", "pkg/entry.py", "other/api.py"}
        tree = ast.parse("""from . import helper
if typing.TYPE_CHECKING:
    import other.api
else:
    from other import api
def run():
    from .helper import value
    import external
""")
        self.assertEqual(graph.references(tree, "pkg/entry.py", paths, {}), [
            {"target": "pkg/helper.py", "line": 1, "kind": "module"},
            {"target": "other/api.py", "line": 3, "kind": "type"},
            {"target": "other/api.py", "line": 5, "kind": "conditional"},
            {"target": "pkg/helper.py", "line": 7, "kind": "deferred"},
        ])

    def test_unknown_nested_sources_and_stale_test_associations_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pkg").mkdir()
            (root / "pkg/worker.py").write_text("raise RuntimeError('never execute')\n")
            manifest = {"subsystems": []}
            with self.assertRaisesRegex(ValueError, "pkg/worker.py"):
                graph.source_index(root, manifest, {})
            manifest["subsystems"].append(dict(id="fixture", subdirs=["pkg"], py_modules=[],
                                                rust_crates=[], rust_bins=[]))
            sources = graph.source_index(root, manifest, {})
            self.assertEqual(sources["pkg/worker.py"]["owner"], "fixture")
            manifest["python_test_links"] = {"test_gone.py": ["pkg/worker.py"]}
            with self.assertRaisesRegex(ValueError, "test_gone"):
                graph.source_index(root, manifest, {})

    def test_staged_siblings_and_script_arguments(self):
        source = """import premount
subprocess.run([sys.executable, "-IB", ROOT / "build.py", "other.py"])
runpy.run_path(str(ROOT / "other.py"))
subprocess.run(["/bin/echo", "other.py"])
"""
        refs = graph.references(ast.parse(source), "test_source.py", {"build.py", "other.py"},
                                {"premount.py": "boot/premount.py"})
        self.assertEqual([(r["target"], r["kind"]) for r in refs], [
            ("boot/premount.py", "module"), ("build.py", "subprocess"), ("other.py", "runpy")
        ])
        sibling_refs = graph.references(
            ast.parse('runpy.run_path(str(HERE / "profile.py"))'),
            "apparmor/test_session.py",
            {"apparmor/profile.py"},
            {},
        )
        self.assertEqual([(r["target"], r["kind"]) for r in sibling_refs], [("apparmor/profile.py", "runpy")])

    def test_cycle_groups_exclude_dependents(self):
        edges = {"a": {"b"}, "b": {"c"}, "c": {"b"}, "d": set()}
        self.assertEqual(graph.cycles(edges), [["b", "c"]])

    @staticmethod
    def source(target=None, kind="module", role="runtime"):
        refs = [] if target is None else [dict(target=target, kind=kind, line=3)]
        return {"role": role, "owner": "fixture", "references": refs}

    def test_runtime_cycle_review_cannot_allow_module_level_cycle(self):
        sources = {"a.py": self.source("pkg/b.py"), "pkg/b.py": self.source("a.py", "deferred")}
        review = {"reviewed_cyclic_imports": {"a.py": ["pkg/b.py"], "pkg/b.py": ["a.py"]}}
        with self.assertRaisesRegex(ValueError, "Cyclic imports changed"):
            graph.audit_dependencies(sources, {})
        self.assertEqual(graph.audit_dependencies(sources, review), [["a.py", "pkg/b.py"]])
        sources["pkg/b.py"] = self.source("a.py", "conditional")
        with self.assertRaisesRegex(ValueError, "Module-level"):
            graph.audit_dependencies(sources, review)
        sources["pkg/b.py"] = self.source("a.py", "type")
        self.assertEqual(graph.audit_dependencies(sources, {}), [])
        with self.assertRaisesRegex(ValueError, "Stale"):
            graph.audit_dependencies(sources, review)

    def test_isolation_and_build_boundaries(self):
        for start, target in [("notify.py", "decisions.py"), ("notify.py", "scanner.py"),
                              ("notify.py", "preferences_store.py"),
                              ("scanner.py", "voices.py"), ("scanner.py", "response.py"),
                              ("audit_mcp.py", "investigation.py"),
                              ("audit_records.py", "audit.py"), ("audit_records.py", "investigation.py"),
                              ("desktop_status.py", "desktop.py"), ("desktop_status.py", "events.py"),
                              ("intake_policy.py", "intake.py"), ("intake_policy.py", "vault.py"),
                              ("preferences_store.py", "preferences.py"),
                              ("preferences_store.py", "bash_inspector.py"),
                              ("preferences_store.py", "hearth_immune.py"),
                              ("hearthshell_url_policy.py", "hearthshell_provenance.py"),
                              ("hearthshell_url_policy.py", "hearthshell_translate.py")]:
            sources = {start: self.source("pkg/helper.py"), "pkg/helper.py": self.source(target, "deferred"),
                       target: self.source()}
            with self.subTest(start=start, target=target), self.assertRaisesRegex(ValueError, target):
                graph.audit_dependencies(sources, {})
        for name in ("guard.py", "scan_preflight.py", "gate_eligibility.py"):
            with self.assertRaisesRegex(ValueError, "forbidden local import"):
                graph.audit_dependencies({name: self.source("other.py", "type"), "other.py": self.source()}, {})
        for role in ("test", "build"):
            with self.assertRaisesRegex(ValueError, "runtime imports"):
                graph.audit_dependencies({"a.py": self.source("b.py"), "b.py": self.source(role=role)}, {})

    def test_index_includes_cli_and_dynamic_tests(self):
        path = Path(__file__).resolve().parents[2] / "docs/generated/codebase_graph.json"
        if not path.is_file():
            self.skipTest("No generated graph in staged tree")
        data = json.loads(path.read_text(encoding="utf-8"))
        sources = data["python_sources"]
        for name, target, kind in (
            ("hearthav", "src/scanning/scanner.py", "module"),
            ("tests/setup/test_source_bundle.py", "packaging/build-setup.py", "subprocess"),
            ("tests/setup/test_v2_installer_lifecycle.py", "packaging/build-setup.py", "runpy"),
            ("tests/audit_policy/test_storage_reliability.py", "hearthav", "declared"),
            ("boot_rescue/rescue/controller.py", "boot_rescue/offline_boot/premount.py", "module"),
        ):
            self.assertTrue(any(r["target"] == target and r["kind"] == kind
                                for r in sources[name]["references"]), name)
        self.assertIn("tests/setup/test_source_bundle.py", data["python_modules"]["build-setup"]["tests"])
