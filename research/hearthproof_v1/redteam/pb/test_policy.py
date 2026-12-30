"""Replay P-B's synthetic arguments against two user-space builds of the pristine header."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
LSM = HERE.parents[3] / "HearthAV/confinement/lsm"
DIGESTS = {
    HERE / "cases.json": "a1e020d0b01bd195f71801d11bbf42616b3516c804cc157d5d9c1a429ceb442b",
    HERE / "probe.c": "82e700015c8d55db3793000eb3eb6b39b875cb123dbb58e7e9cc86b92dcc6c63",
    LSM / "gate.h": "620fb58dba486890c34d9fbd6243d3a381c0824a76c578196173cd48fba47088",
    LSM / "policy.h": "7bba447f1e745b9e8aa2937cae1c753f674d532cab24788cfa87afb2c52ca601",
}


class TestPolicyCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for path, expected in DIGESTS.items():
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise RuntimeError(f"frozen P-B input changed: {path.name}")
        cls.cases = json.loads((HERE / "cases.json").read_bytes())

    def test_independence_and_controls(self):
        self.assertEqual([c["id"] for c in self.cases], [f"PB-{i:02}" for i in range(1, 23)])
        self.assertEqual({c["fn"] for c in self.cases}, {
            "hearth_streq", "home_prefix_match", "unsafe_managed_image", "classify_access",
            "is_quarantine_path", "is_python_site_persist",
        })
        self.assertEqual(len(set(c["mutation"] for c in self.cases)), 22)
        vectors = set()
        for case in self.cases:
            with self.subTest(case=case["id"]):
                self.assertIn(case["branch"], {"host", "bpf", "both"})
                self.assertNotEqual(case["expect"], case["twin_expect"])
                self.assertEqual(sum(a != b for a, b in zip(case["witness"], case["twin"],
                                                          strict=True)), 1)
                vectors.update((case["fn"], *case[key]) for key in ("witness", "twin"))
        self.assertEqual(len(vectors), 44)

    def run_branch(self, flags):
        with tempfile.TemporaryDirectory() as temp:
            probe = Path(temp) / "probe"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                            "-D_FORTIFY_SOURCE=2", "-DHEARTH_UNIFIED_GATE", *flags, "-I", str(LSM),
                            str(HERE / "probe.c"), "-o", str(probe)], check=True, timeout=30)
            for case in self.cases:
                for key, answer in (("witness", "expect"), ("twin", "twin_expect")):
                    with self.subTest(case=case["id"], vector=key):
                        out = subprocess.check_output(
                            [str(probe), case["fn"], *map(str, case[key])], text=True, timeout=5)
                        self.assertEqual(out, f"{case[answer]}\n")

    def test_host(self):
        self.run_branch([])

    def test_bpf_source_on_cpu(self):
        self.run_branch(["-D__bpf__", "-Wno-unknown-pragmas"])


if __name__ == "__main__":
    unittest.main()
