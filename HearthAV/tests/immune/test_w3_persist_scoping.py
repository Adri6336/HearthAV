# SPDX-License-Identifier: GPL-2.0-only
"""Focused unit tests for Workstream W3: persistence verification scoping & inventory roots."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import hearth_immune_inventory as inv
import hearth_immune_verify as hv


class PersistScopingTests(unittest.TestCase):
    def test_verifier_orders_tainted_first_and_never_hides_unexpected_residuals(self):
        import os
        with tempfile.TemporaryDirectory() as td:
            real_hook = Path(td) / "real_hook.sh"
            real_hook.write_text("#!/bin/sh\n")
            sym_hook = Path(td) / "sym_hook.sh"
            sym_hook.symlink_to(real_hook)
            other_rc = Path(td) / "bashrc_unexpected"
            other_rc.write_text("# rogue\n")

            healer = Mock()
            healer.mountinfo_path = Path(td) / "mountinfo"
            healer.is_system_path.return_value = False
            healer.scan_diffs.return_value = [
                {"path": str(other_rc), "kind": "modified", "vector": "V04"},
                {"path": str(real_hook), "kind": "added", "vector": "V07"},
            ]
            verifier = hv.PostHealVerifier(
                proc_root=Path(td) / "proc",
                mountinfo_path=healer.mountinfo_path,
                persist_healer=healer,
            )
            # Symlink normalized via realpath; scoped tainted_paths stays M5-eligible while
            # unrelated inventory drift becomes a calm L0 advisory outside persistence_residuals.
            rep = verifier.verify("inc-1", tainted_paths=(sym_hook,))
            self.assertEqual(
                rep.persistence_residuals,
                (os.path.realpath(real_hook),),
            )
            by_code = {f.code: f for f in rep.findings}
            self.assertEqual(by_code["PERSISTENCE_RESIDUAL"].artifact, os.path.realpath(real_hook))
            self.assertEqual(by_code["UNATTRIBUTED_PERSISTENCE_DRIFT"].artifact, os.path.realpath(other_rc))
            self.assertEqual(by_code["UNATTRIBUTED_PERSISTENCE_DRIFT"].severity, hv.TrustLevel.L0)

    def test_scoped_unattributed_drift_does_not_escalate_m5(self):
        import os
        with tempfile.TemporaryDirectory() as td:
            clean_hook = Path(td) / "clean_hook.sh"
            other_rc = Path(td) / "bashrc_user_edit"
            other_rc.write_text("# benign user edit\n")

            healer = Mock()
            healer.mountinfo_path = Path(td) / "mountinfo"
            healer.is_system_path.return_value = False
            healer.scan_diffs.return_value = [
                {"path": str(other_rc), "kind": "modified", "vector": "V04"},
            ]
            verifier = hv.PostHealVerifier(
                proc_root=Path(td) / "proc",
                mountinfo_path=healer.mountinfo_path,
                persist_healer=healer,
            )
            for scope in ((clean_hook,), ()):
                rep = verifier.verify("inc-clean", tainted_paths=scope)
                self.assertEqual(rep.verdict, hv.VerifyVerdict.VERIFIED_CLEAN)
                self.assertEqual(rep.effective_trust_level, hv.TrustLevel.L0)
                self.assertEqual(rep.persistence_residuals, ())
                self.assertEqual(len(rep.findings), 1)
                self.assertEqual(rep.findings[0].code, "UNATTRIBUTED_PERSISTENCE_DRIFT")
                self.assertEqual(rep.findings[0].artifact, os.path.realpath(other_rc))

            # Unscoped verification (tainted_paths=None) still treats drift as a residual.
            rep_full = verifier.verify("cli-verify")
            self.assertEqual(rep_full.verdict, hv.VerifyVerdict.RESIDUAL_DETECTED)
            self.assertEqual(rep_full.persistence_residuals, (os.path.realpath(other_rc),))

    def test_inventory_roots_include_ai_and_shell_surfaces(self):
        from hi_bindings import PersistenceVector

        home = Path("/home/tester")
        roots = inv._vector_roots(home, Path("/"), [], [])
        all_paths = {str(p) for vals in roots.values() for p in vals}
        for rel in (
            ".claude/hooks",
            ".claude/CLAUDE.md",
            ".codex/config.toml",
            ".gemini/settings.json",
            ".cursor/rules",
            ".config/Cursor/User/settings.json",
            ".config/git/config",
            ".config/git/hooks",
            ".npmrc",
            ".pypirc",
            ".config/direnv",
            ".envrc",
            ".config/pipewire",
            ".config/wireplumber",
            ".config/autostart-scripts",
            ".config/xdg-desktop-portal",
            ".ssh/config",
            ".bashrc.d",
            ".bash_logout",
        ):
            self.assertIn(str(home / rel), all_paths)

        for rel in (".codex/config.toml", ".gemini/settings.json", ".config/git/hooks", ".npmrc", ".pypirc"):
            self.assertIn(home / rel, roots[PersistenceVector.GIT_HOOKS_DEV])
        for rel in (".config/direnv", ".envrc"):
            self.assertIn(home / rel, roots[PersistenceVector.SHELL_PROFILE])
        for rel in (".config/pipewire", ".config/wireplumber", ".config/autostart-scripts", ".config/xdg-desktop-portal"):
            self.assertIn(home / rel, roots[PersistenceVector.XDG_AUTOSTART])

    def test_w2b_expanded_roots_collect_recursively_and_never_follow_symlinks(self):
        import hearth_immune

        if not hearth_immune.available():
            self.skipTest("HearthImmune native library unavailable")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            home = base / "home"
            sys_root = base / "sys"
            outside = base / "outside"
            home.mkdir()
            sys_root.mkdir()
            outside.mkdir()
            secret = outside / "escape.conf"
            secret.write_text("# must not be traversed\n", encoding="utf-8")

            expected_files = (
                home / ".codex" / "config.toml",
                home / ".gemini" / "settings.json",
                home / ".config" / "git" / "hooks" / "post-checkout",
                home / ".npmrc",
                home / ".pypirc",
                home / ".envrc",
                home / ".config" / "direnv" / "lib" / "helper.sh",
                home / ".config" / "pipewire" / "pipewire.conf.d" / "99-test.conf",
                home / ".config" / "wireplumber" / "wireplumber.conf.d" / "99-test.conf",
                home / ".config" / "autostart-scripts" / "startup.sh",
                home / ".config" / "xdg-desktop-portal" / "portals.conf",
            )
            for f in expected_files:
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("# fixture\n", encoding="utf-8")

            sym = home / ".config" / "pipewire" / "link.conf"
            sym.symlink_to(outside)

            core = hearth_immune.HICore()
            collector = inv.Inventory(core)
            roots = collector.roots(home, sys_root, [])
            found = collector.collect(home, roots)
            for f in expected_files:
                self.assertIn(str(f), found)
            # Symlink itself is observed without descending into target dir.
            self.assertIn(str(sym), found)
            self.assertNotIn(str(secret), found)
            self.assertNotIn(str(sym / "escape.conf"), found)


if __name__ == "__main__":
    unittest.main()
