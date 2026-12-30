"""Replay the independent H2 contract against the frozen P-B expectations."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
LSM = HERE.parents[3] / "HearthAV/confinement/lsm"
PB = HERE.parents[1] / "redteam/pb"
PINS = {
    LSM / "policy.h": "7bba447f1e745b9e8aa2937cae1c753f674d532cab24788cfa87afb2c52ca601",
    LSM / "gate.h": "620fb58dba486890c34d9fbd6243d3a381c0824a76c578196173cd48fba47088",
    PB / "cases.json": "a1e020d0b01bd195f71801d11bbf42616b3516c804cc157d5d9c1a429ceb442b",
    PB / "probe.c": "82e700015c8d55db3793000eb3eb6b39b875cb123dbb58e7e9cc86b92dcc6c63",
    HERE / "spec.h": "e49b73e6997cfaef1ef7b910e4b81d92a8b125b7ed745c7b6d1c77be8d38ce9b",
}
NAMES = {
    "hearth_streq": "spec_compare", "home_prefix_match": "spec_home",
    "unsafe_managed_image": "spec_unsafe", "is_quarantine_path": "spec_quarantine",
    "is_python_site_persist": "spec_python", "classify_access": "spec_classify",
}


class TestContract(unittest.TestCase):
    def test_frozen_examples(self):
        for path, digest in PINS.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, path.name)
        cases = json.loads((PB / "cases.json").read_bytes())
        self.assertEqual(len(cases), 22)
        self.assertEqual(set(NAMES), {c["fn"] for c in cases})
        # Reuse only C0's argument marshaller. Compile from stdin, excluding
        # policy.h entirely, with private symbol bindings for all six oracles.
        source = (PB / "probe.c").read_text(encoding="utf-8")
        self.assertEqual(source.count('#include "policy.h"'), 1)
        source = source.replace('#include "policy.h"', '#include "gate.h"\n#include "spec.h"')
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "oracle"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                            "-DHEARTH_UNIFIED_GATE", "-I", str(LSM), "-I", str(HERE),
                            *(f"-D{name}={spec}" for name, spec in NAMES.items()),
                            "-x", "c", "-", "-o", str(probe)],
                           input=source, text=True, check=True, timeout=30)
            for case in cases:
                for arg, answer in (("witness", "expect"), ("twin", "twin_expect")):
                    with self.subTest(case=case["id"], part=arg):
                        actual = subprocess.check_output(
                            [str(probe), case["fn"], *map(str, case[arg])], text=True, timeout=5)
                        self.assertEqual(actual, f"{case[answer]}\n")


if __name__ == "__main__":
    unittest.main()
