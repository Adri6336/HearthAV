"""Negative controls for receipt interpretation. No Docker, KVM or kernel access."""

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import replay


class ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads((HERE / "receipt.json").read_bytes())
        cls.archive = replay.sources()

    def test_regrade_all_boots(self):
        replay.validate(self.original, self.archive)

    def test_paired_observations_and_source_identity(self):
        for edit in (lambda data: data["boots"].pop(),
                     lambda data: data["boots"][2].update(boot_id=data["boots"][0]["boot_id"]),
                     lambda data: data["boots"][0].update(returncode=1),
                     lambda data: data["boots"][0]["markers"].remove("CORE_DENIALS_PASS"),
                     lambda data: data["boots"][1].update(markers=replay.expected("active")),
                     lambda data: data.update(image="other"),
                     lambda data: data.update(source_sha256="0" * 64)):
            with self.subTest(edit=edit):
                data = deepcopy(self.original)
                edit(data)
                with self.assertRaises(ValueError):
                    replay.validate(data, self.archive)

    def test_log_parser_does_not_infer_a_pass_from_exit_alone(self):
        for row in self.original["boots"]:
            identity = f'CORE_GUEST {replay.RELEASE} {row["boot_id"]}'
            lines = ["/opt/vm-lab/vmlinuz: OK", "Detected virtualization kvm.", identity, *row["markers"]]
            raw = "\n".join(lines).encode()
            self.assertEqual(replay.parse(raw, row["mode"])["markers"], row["markers"])
            for line in lines:
                with self.assertRaises(ValueError):
                    replay.parse(raw.replace(line.encode(), b""), row["mode"])
            with self.assertRaises(ValueError):
                replay.parse(raw + b"\nHEARTH-VM-EXIT 1\n", row["mode"])


if __name__ == "__main__":
    unittest.main()
