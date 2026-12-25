# SPDX-License-Identifier: GPL-2.0-only
"""Verify auto-generated architecture/security docs remain in sync with live code."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
GEN_DOCS = ROOT / "tools" / "gen_docs.py"
MANIFEST = ROOT / "docs" / "subsystems.json"


class AutoDocumentationDrift(unittest.TestCase):
    @unittest.skipUnless(MANIFEST.is_file(), "Requires Rust sources")
    def test_listener_and_client_names_come_from_socket_calls(self):
        from tools import gen_docs

        ipc = gen_docs.extract_abi_bpf_ipc()["ipc"]
        self.assertEqual(ipc["ctl_sockets"], ["alerts", "alerts-v2", "alerts-v3", "apps", "control"])
        self.assertEqual(ipc["listeners"], ipc["ctl_sockets"] + ["feed", "gate"])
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

    def test_generated_docs_and_links_are_fresh(self):
        if not GEN_DOCS.is_file() or not MANIFEST.is_file():
            self.skipTest("Running outside full repository checkout (no docs/tools tree).")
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
