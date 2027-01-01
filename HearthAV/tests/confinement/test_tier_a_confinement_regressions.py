# SPDX-License-Identifier: GPL-2.0-only
"""Offline deterministic regression tests for Tier A legacy_kernel_confinement audit fixes (ADR-0022)."""
import hashlib
import json
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
LEGACY_UNITS = (
    "hearthav-input@.service",
    "hearthav-lsm@.service",
    "hearthav-protect@.service",
    "hearthav-sensor@.service",
    "hearthav-shield@.service",
)


class TestTierAConfinementRegressions(unittest.TestCase):
    def test_apparmor_profile_uses_pix_transition(self) -> None:
        prof = (REPO / "HearthAV/confinement/apparmor/hearthav-session-alex").read_text(encoding="utf-8")
        self.assertIn("/** Pix,", prof)

    def test_legacy_units_conflict_with_hearthd(self) -> None:
        for name in LEGACY_UNITS:
            text = (REPO / "HearthAV/system" / name).read_text(encoding="utf-8")
            self.assertIn("hearthd.service", text, name)
            self.assertIn("Conflicts=", text, name)
        exec_gate = (REPO / "HearthAV/confinement/exec-gate/hearthav-exec-gate.service").read_text(encoding="utf-8")
        self.assertIn("Conflicts=", exec_gate)
        self.assertIn("hearthd.service", exec_gate)

    def test_script_guest_purges_internal_modules_and_clamps_landlock(self) -> None:
        src = (REPO / "HearthAV/src/unified_core/script_guest.py").read_text(encoding="utf-8")
        self.assertIn("sys.modules", src)
        self.assertIn("3 if abi >= 6 else 0", src)

    def test_legacy_bpf_sha256_freeze_intact(self) -> None:
        gov = json.loads((REPO / "HearthAV/docs/subsystems/_governance.json").read_text(encoding="utf-8"))
        pins = gov.get("architecture_budgets", {}).get("legacy_bpf_freeze_sha256", {})
        self.assertTrue(pins)
        for rel, expected in pins.items():
            digest = hashlib.sha256((REPO / "HearthAV" / rel).read_bytes()).hexdigest()
            self.assertEqual(digest, expected, rel)


if __name__ == "__main__":
    unittest.main()
