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
            # PoC #16: symlink normalized via realpath, tainted ordered FIRST, unexpected NEVER hidden!
            rep = verifier.verify("inc-1", tainted_paths=(sym_hook,))
            self.assertEqual(
                rep.persistence_residuals,
                (os.path.realpath(real_hook), os.path.realpath(other_rc)),
            )

    def test_inventory_roots_include_ai_and_shell_surfaces(self):
        home = Path("/home/tester")
        roots = inv._vector_roots(home, Path("/"), [], [])
        all_paths = {str(p) for vals in roots.values() for p in vals}
        for rel in (
            ".claude/hooks",
            ".claude/CLAUDE.md",
            ".cursor/rules",
            ".config/Cursor/User/settings.json",
            ".config/git/config",
            ".ssh/config",
            ".bashrc.d",
            ".bash_logout",
        ):
            self.assertIn(str(home / rel), all_paths)


if __name__ == "__main__":
    unittest.main()
