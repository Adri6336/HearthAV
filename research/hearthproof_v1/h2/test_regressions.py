"""Regrade the archived KVM evidence and compare it with the host run offline."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import judge
import pins
import regressions
import run

HERE = pins.HERE / "evidence"
REGRESSION = HERE / "regression"


class Regressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = judge.read_json((REGRESSION / "regressions.json").read_bytes())

    def test_boot_scope(self):
        self.assertEqual(self.data["image"], regressions.IMAGE)
        self.assertEqual(self.data["caps"], regressions.CAPS)
        self.assertEqual(self.data["cflags"], list(regressions.CFLAGS))
        self.assertEqual(self.data["vm_runner_sha256"], regressions.LAB_SHA)
        self.assertEqual(pins.sha((pins.ROOT / regressions.LAB).read_bytes()), regressions.LAB_SHA)
        first, second = self.data["boots"]
        self.assertNotEqual(first["boot_id_sha256"], second["boot_id_sha256"])
        for index, boot in enumerate(self.data["boots"]):
            self.assertEqual(boot["interfaces"], ["lo"])
            self.assertEqual(boot["uid"], 1000)
            runner = boot["runner"]
            self.assertTrue(runner["ok"])
            self.assertEqual(runner["exit_code"], 0)
            self.assertEqual(runner["guest_kernel"], boot["kernel"])
            self.assertEqual(runner["stderr"], "")
            self.assertIn("report.json", runner["output_files"])
            roots = regressions.CORE + (regressions.solver_files() if not index else ())
            pins_by_name = {name: pins.sha((pins.ROOT / name).read_bytes()) for name in roots}
            if index == 0:
                pins_by_name.update({"cbmc": pins.CBMC_SHA256, pins.SPEC: pins.SOURCES[pins.SPEC]})
            self.assertEqual(boot["packed_sha256"], pins_by_name)

    def test_regressions(self):
        common = {"test_gate", "test_managed", "test_gate_build", "test_managed_build", "test_policy"}
        for index, machine in enumerate([self.data["host"], *self.data["boots"]]):
            self.assertGreater(machine["uid"], 0)
            tests = machine["tests"]
            self.assertEqual(set(tests), common if index else common | {"test_desk"})
            self.assertTrue(all(test["exit_code"] == 0 for test in tests.values()))
            self.assertIn("tests passed", tests["test_gate"]["log"])
            self.assertRegex(tests["test_policy"]["log"], r"Ran 3 tests in [^\n]+\n\nOK\n$")
            if index == 0:
                self.assertRegex(tests["test_desk"]["log"], r"Ran 12 tests in [^\n]+\n\nOK\n$")

    def test_solver_matches_host(self):
        host = run.verify(HERE / "host")
        guest = run.verify(REGRESSION / "solver")
        first, second = self.data["boots"]
        self.assertNotIn("solver", second)
        self.assertEqual(first["solver"]["exit_code"], 0)
        self.assertEqual(guest["tool"]["kernel"], first["kernel"])
        recorded = judge.read_json(first["solver"]["log"])
        self.assertEqual(recorded, {k: guest[k] for k in ("proof_seconds", "mutation_seconds",
                                                        "wall_seconds", "summary")})
        self.assertEqual(guest["summary"]["cbmc_gate"], "PASS")
        self.assertEqual(guest["summary"], host["summary"])
        self.assertEqual(guest["output_sha256"]["traces.json"], host["output_sha256"]["traces.json"])
        for a, b in zip(host["jobs"], guest["jobs"], strict=True):
            for key in ("id", "args", "source_sha256", "counts", "properties", "exit_code"):
                self.assertEqual(a[key], b[key])


if __name__ == "__main__":
    unittest.main()
