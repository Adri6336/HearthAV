# SPDX-License-Identifier: GPL-2.0-only
"""Verify auto-generated architecture/security docs remain in sync with live code."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
GEN_DOCS = ROOT / "tools" / "gen_docs.py"
MANIFEST = ROOT / "docs" / "subsystems.json"


def _has_source_inventory(root):
    """Keep checking damaged checkouts even if one source of inventory disappears."""
    return any(marker.exists() for marker in (
        root.parent / ".git", root / "core/Cargo.toml", root / "docs/generated",
    ))


class AutoDocumentationDrift(unittest.TestCase):
    @unittest.skipUnless(MANIFEST.is_file(), "Requires Rust sources")
    def test_listener_and_client_names_come_from_socket_calls(self):
        from tools import gen_docs

        ipc = gen_docs.extract_abi_bpf_ipc()["ipc"]
        self.assertEqual(ipc["ctl_sockets"], ["alerts", "alerts-v2", "alerts-v3", "apps", "control"])
        self.assertEqual(ipc["listeners"], ipc["ctl_sockets"] + ["feed", "gate", "wall-cues"])
        for site in ipc["listener_sites"] + ipc["ctl_sites"]:
            self.assertTrue((ROOT.parent / site["file"]).is_file())
            self.assertGreater(site["line"], 0)
        commands = gen_docs.extract_cli_and_prefs()["hearth_ctl"]
        for command in ('"edit"', '"confirm"', '"firewall-handle"', '"job-bind"'):
            match, = [c for c in commands if command in c["pattern"]]
            self.assertIn("root", match["privilege"])

    @unittest.skipUnless(MANIFEST.is_file(), "Requires the full unit and packaging inventory")
    def test_unit_identities_match_packaging_and_dynamic_user(self):
        from tools import gen_docs
        import guard

        expected = {src for dest, src in guard.SOURCES.items()
                    if dest.startswith("usr/lib/systemd/user/")}
        self.assertEqual(gen_docs.packaged_user_units(), expected)
        units = {u["unit"]: u for u in gen_docs.extract_trust_boundaries()["units"]}
        for path in expected:
            self.assertEqual(units[path]["identity"], "(user session)")
        journal = units["core/system/hearth-journal@.service"]
        self.assertEqual(journal["identity"], "(dynamic user)")
        self.assertIn("MESSAGE_ID=", journal["exec"])
        self.assertEqual(units["system/hearthav-monitor@.service"]["identity"], "%i")

    @unittest.skipUnless(MANIFEST.is_file(), "Requires full repository checkout")
    def test_privileged_cap_unit_cannot_belong_to_unprivileged_subsystem(self):
        from tools import gen_docs

        manifest = {
            "subsystems": [
                {
                    "id": "unpriv",
                    "privilege": "unprivileged-user",
                    "py_modules": [],
                    "rust_crates": [],
                    "rust_bins": [],
                    "c_files": [],
                    "systemd_units": ["system/fixture-cap.service"],
                }
            ]
        }
        trust = {"units": [{"unit": "system/fixture-cap.service", "flags": ["PRIVILEGED_CAPS"]}]}
        _, errors = gen_docs.audit_classification(manifest, {}, {}, trust)
        self.assertTrue(any("Privilege-tier mismatch" in err and "fixture-cap.service" in err for err in errors), errors)

    @unittest.skipUnless(MANIFEST.is_file(), "Requires full repository checkout")
    def test_ffi_mode_distinguishes_preload_only_from_typed_and_untyped(self):
        from tools import gen_docs

        mods, _, _ = gen_docs.extract_python_modules()
        self.assertEqual(mods["bash_inspector"]["ffi_mode"], "preload-only")
        self.assertEqual(mods["hi_bindings"]["ffi_mode"], "typed")
        for name, info in mods.items():
            if info["uses_ctypes"]:
                self.assertIn(info["ffi_mode"], {"typed", "preload-only"}, name)

    @unittest.skipUnless(MANIFEST.is_file(), "Requires full repository checkout")
    def test_extracted_preferences_match_live_schema(self):
        from tools import gen_docs
        import preferences
        import preferences_store

        extracted = gen_docs.extract_cli_and_prefs()["preferences"]
        self.assertEqual(extracted["DEFAULTS"], preferences_store.DEFAULTS)
        self.assertEqual(extracted["ENHANCED"], preferences_store.ENHANCED)
        self.assertEqual(extracted["CHOICES"], preferences_store.CHOICES)
        self.assertEqual(preferences.DEFAULTS, preferences_store.DEFAULTS)
        self.assertEqual(preferences.ENHANCED, preferences_store.ENHANCED)
        self.assertEqual(preferences.CHOICES, preferences_store.CHOICES)
        for opt_in in ("bash_inspector", "pause_process", "auto_quarantine", "immune_heal"):
            self.assertIs(extracted["DEFAULTS"][opt_in], False)

    @unittest.skipUnless(MANIFEST.is_file(), "Requires full repository checkout")
    def test_size_budget_ratchet_enforces_module_function_rust_and_docstring_gates(self):
        from tools import gen_docs

        base_manifest = {
            "size_budgets": {
                "max_py_module_loc": 2000,
                "max_py_function_loc": 300,
                "max_rust_file_loc": 2500,
                "require_py_module_docstrings": True,
                "legacy_py_module_caps": {},
                "legacy_py_function_caps": {"legacy_mod.py:big_fn": 350},
                "legacy_rust_file_caps": {},
            }
        }
        clean_py = {
            "legacy_mod": {
                "loc": 900,
                "rel": "src/core/legacy_mod.py",
                "summary": "Legacy module with one capped function.",
                "long_functions": [{"name": "big_fn", "line": 10, "end_line": 359, "loc": 350}],
            }
        }
        clean_rs = {
            "hearth-demo": {
                "files": [
                    {"path": "HearthAV/core/crates/hearth-demo/src/lib.rs", "loc": 1200},
                    {"path": "HearthAV/core/target/debug/build/generated.rs", "loc": 9999},
                ]
            }
        }

        summary, errors = gen_docs.audit_size_budgets(base_manifest, clean_py, clean_rs)
        self.assertEqual(errors, [])
        self.assertEqual(summary["largest_py_module_loc"], 900)
        self.assertEqual(summary["largest_rust_file_loc"], 1200)

        # Oversized Python module + missing docstring
        bad_py = {
            **clean_py,
            "bloated": {
                "loc": 2001,
                "rel": "src/core/bloated.py",
                "summary": "(no docstring)",
                "long_functions": [],
            },
        }
        _, errs = gen_docs.audit_size_budgets(base_manifest, bad_py, clean_rs)
        self.assertTrue(any("bloated.py exceeds modularity budget" in e for e in errs), errs)
        self.assertTrue(any("Missing module docstring" in e and "bloated.py" in e for e in errs), errs)

        # New oversized Python function + regressed legacy cap (+1 line)
        bad_fn_py = {
            "legacy_mod": {
                "loc": 905,
                "rel": "src/core/legacy_mod.py",
                "summary": "Legacy module.",
                "long_functions": [
                    {"name": "big_fn", "line": 10, "end_line": 360, "loc": 351},
                    {"name": "new_giant", "line": 400, "end_line": 700, "loc": 301},
                ],
            }
        }
        _, errs = gen_docs.audit_size_budgets(base_manifest, bad_fn_py, clean_rs)
        self.assertTrue(any("legacy_mod.py:big_fn" in e and "grew past legacy cap" in e for e in errs), errs)
        self.assertTrue(any("legacy_mod.py:new_giant" in e and "exceeds modularity budget" in e for e in errs), errs)

        # Ratchet requires lowering cap when legacy function shrinks, and removing cap once < 300 LOC
        shrunk_fn_py = {
            "legacy_mod": {
                "loc": 880,
                "rel": "src/core/legacy_mod.py",
                "summary": "Legacy module.",
                "long_functions": [{"name": "big_fn", "line": 10, "end_line": 339, "loc": 330}],
            }
        }
        _, errs = gen_docs.audit_size_budgets(base_manifest, shrunk_fn_py, clean_rs)
        self.assertTrue(any("Ratchet legacy_py_function_caps" in e and "lower the cap" in e for e in errs), errs)

        resolved_fn_py = {
            "legacy_mod": {
                "loc": 800,
                "rel": "src/core/legacy_mod.py",
                "summary": "Legacy module.",
                "long_functions": [],
            }
        }
        _, errs = gen_docs.audit_size_budgets(base_manifest, resolved_fn_py, clean_rs)
        self.assertTrue(any("Stale legacy_py_function_caps" in e and "remove cap" in e for e in errs), errs)

        # Oversized Rust source file
        bad_rs = {
            "hearth-demo": {
                "files": [{"path": "HearthAV/core/crates/hearth-demo/src/huge.rs", "loc": 2501}]
            }
        }
        _, errs = gen_docs.audit_size_budgets(base_manifest, clean_py, bad_rs)
        self.assertTrue(any("huge.rs exceeds modularity budget" in e for e in errs), errs)

    def test_registry_alone_is_not_a_full_source_inventory(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "HearthAV"
            (root / "docs").mkdir(parents=True)
            (root / "docs/subsystems.json").touch()
            self.assertFalse(_has_source_inventory(root))
            for marker in (root.parent / ".git", root / "core/Cargo.toml", root / "docs/generated"):
                with self.subTest(marker=marker.name):
                    marker.parent.mkdir(exist_ok=True)
                    marker.touch()
                    self.assertTrue(_has_source_inventory(root))
                    marker.unlink()

    def test_generated_docs_and_links_are_fresh(self):
        # check-source runs --check before packaging. Its reduced test copy
        # also contains the registry, verified in test_shipping_closure.
        if not _has_source_inventory(ROOT):
            self.skipTest("Reduced checkout without Git, Cargo workspace or generated ledgers.")
        self.assertTrue(GEN_DOCS.is_file())
        self.assertTrue(MANIFEST.is_file())
        res = subprocess.run(
            [sys.executable, "-IB", str(GEN_DOCS), "--check"],
            cwd=ROOT.parent,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, msg=f"{res.stdout}\n{res.stderr}")
        self.assertIn("0 broken", res.stdout)


if __name__ == "__main__":
    unittest.main()
