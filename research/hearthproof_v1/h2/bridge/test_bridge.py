"""Verify H2 receipt bindings offline without executing Lean."""

import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_bridge as first
import verify_extended as extended


class ProofReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checker = first.load_checker()
        cls.hp, cls.lock = cls.checker.host_tools()

    def check(self, name, driver, source, count, declarations, digest):
        record = json.loads((HERE / name).read_bytes())
        files, cfg = source(self.checker, self.hp, self.lock)
        self.assertEqual(record["driver_sha256"], self.checker.sha(Path(driver.__file__).read_bytes()))
        self.assertEqual(record["shared_checker_sha256"], first.DRIVER_SHA)
        self.assertEqual(record["host_tool_sha256"], self.checker.TOOL_HASH)
        self.assertEqual(record["claims_revision"], driver.SPEC)
        self.assertEqual(record["proofs_revision"], driver.PROOFS)
        self.assertEqual(record["lean_commit"], self.lock["lean_commit"])
        self.assertEqual(record["sha256"], {k: self.checker.sha(v) for k, v in files.items()})
        self.assertEqual(record["claims"], {t: self.checker.claim(t) for t in cfg["theorem_names"]})
        self.assertEqual(len(record["claims"]), count)
        self.assertEqual(record["permitted_axioms"], cfg["permitted_axioms"])
        self.assertIs(record["sandboxed"], True)
        self.assertEqual(record["verdict"], "accepted")
        self.assertEqual(record["steps"], dict.fromkeys(self.hp.STEPS, "success"))
        self.assertEqual(record["kernels"], dict.fromkeys(self.hp.KERNELS, "success"))
        self.assertEqual(record["lean4lean_declarations"], declarations)
        self.assertEqual(record["standalone_replay"], "success")
        self.assertEqual(record["export_sha256"], digest)
        return record

    def test_original_and_extension(self):
        old = self.check("receipt.json", first, first.bridge_project, 7, 1551,
                         "62edf701061ebca2a45e523ab8f4830a37017e7543790e4520c1c8a6fc041178")
        latest = self.check("extended.json", extended, extended.project, 8, 1555,
                            "3c2c3625c58ed06a672d72e22065618baa6721eb27d1cdf63f04e23f7f823acd")
        self.assertEqual(latest["first_claims_revision"], first.SPEC)
        self.assertEqual(latest["first_proofs_revision"], first.PROOFS)
        self.assertEqual(latest["claims"], old["claims"] |
                         {"HearthProof.H2.fixedSubstitution": "HearthProof.H2.FixedSubstitution"})


if __name__ == "__main__":
    unittest.main()
