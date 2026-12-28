# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for the shared setup_stage staging and platform-probe module."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import portable
import setup_stage


class SetupStageTests(unittest.TestCase):
    """Verify setup_stage invariants and portable.py re-export parity."""

    def test_platform_problem_rejects_bad_configs(self):
        base = dict(
            architecture=True,
            python_compatible=True,
            sqlite_compatible=True,
            landlock_abi=3,
        )
        self.assertIsNone(setup_stage.platform_problem(base))
        self.assertIn("64-bit", setup_stage.platform_problem({**base, "architecture": False}))
        self.assertIn("Python 3.10", setup_stage.platform_problem({**base, "python_compatible": False}))
        self.assertIn("SQLite 3.35", setup_stage.platform_problem({**base, "sqlite_compatible": False}))
        self.assertIn("ABI 0", setup_stage.platform_problem({**base, "landlock_abi": 0}))
        self.assertIsNone(setup_stage.platform_problem({**base, "landlock_abi": None}, require_probe=False))
        self.assertEqual(
            setup_stage.platform_problem({**base, "landlock_abi": None}, require_probe=True),
            setup_stage.UNCONFIRMED_ABI,
        )

    def test_portable_reexports_setup_stage_and_stage_compiles(self):
        self.assertIs(portable.sources, setup_stage.sources)
        self.assertIs(portable.source_path, setup_stage.source_path)
        self.assertIs(portable.stage, setup_stage.stage)
        self.assertIs(portable.scanner_platform, setup_stage.scanner_platform)
        self.assertIs(portable.platform_problem, setup_stage.platform_problem)
        self.assertIn("setup_stage.py", setup_stage.sources())
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "stage"
            setup_stage.stage(dest)
            self.assertTrue((dest / "hearthav").is_file())
            self.assertTrue((dest / "setup_stage.py").is_file())

    def test_memory_and_runtime_advice(self):
        self.assertIsNone(setup_stage.memory_advice({"available_mib": 4096, "visible_cgroup_max_mib": None}))
        self.assertIn("512 MiB", setup_stage.memory_advice({"available_mib": 4096, "visible_cgroup_max_mib": 512}))
        self.assertIn("unknown", setup_stage.memory_advice({"available_mib": None, "visible_cgroup_max_mib": None}))
        notes = setup_stage.runtime_advice({
            "proc_self_fd": False,
            "seccomp_mode": None,
            "memory": {"available_mib": 512, "visible_cgroup_max_mib": None},
        })
        self.assertEqual(len(notes), 2)


if __name__ == "__main__":
    unittest.main()
