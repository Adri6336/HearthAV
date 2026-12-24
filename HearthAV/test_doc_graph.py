# SPDX-License-Identifier: GPL-2.0-only
"""Fixtures for the static change-impact index and its ownership gate."""
import ast
import json
from pathlib import Path
import tempfile
import unittest

from tools import python_graph as graph


class PythonGraph(unittest.TestCase):
    def test_stale_workflow_symbol_fails(self):
        fixture = {"audit_flows": {"demo": [
            {"step": "Scan", "code": ["scanner.inspect_file"], "tests": ["test_response.Gone.test_missing"]}
        ]}}
        with self.assertRaisesRegex(ValueError, "Gone.test_missing"):
            graph.audit_flows(Path(__file__).resolve().parent, fixture)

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

    def test_cycle_groups_exclude_dependents(self):
        edges = {"a": {"b"}, "b": {"c"}, "c": {"b"}, "d": set()}
        self.assertEqual(graph.cycles(edges), [["b", "c"]])

    def test_index_includes_cli_and_dynamic_tests(self):
        path = Path(__file__).resolve().parent / "docs/generated/codebase_graph.json"
        if not path.is_file():
            self.skipTest("No generated graph in staged tree")
        data = json.loads(path.read_text(encoding="utf-8"))
        sources = data["python_sources"]
        for name, target, kind in (
            ("hearthav", "scanner.py", "module"),
            ("test_source_bundle.py", "build-setup.py", "subprocess"),
            ("test_v2_installer_lifecycle.py", "build-setup.py", "runpy"),
            ("test_storage_reliability.py", "hearthav", "declared"),
            ("rescue/controller.py", "offline_boot/premount.py", "module"),
        ):
            self.assertTrue(any(r["target"] == target and r["kind"] == kind
                                for r in sources[name]["references"]), name)
        self.assertIn("test_source_bundle.py", data["python_modules"]["build-setup"]["tests"])
