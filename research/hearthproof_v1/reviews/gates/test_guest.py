# SPDX-License-Identifier: GPL-2.0-only
"""Regrade saved guest traces and exercise negative controls without a VM."""

import gzip
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
GUEST = runpy.run_path(str(HERE / "guest.py"))
LOGS = HERE / "guests"


class GuestEvidence(unittest.TestCase):
    def test_lifecycle(self):
        for mode, original in (
            ("old-execution", b"AssertionError: First native launch succeeded"),
            ("old-input", b"PYTHON_LANDLOCK_PASS"),
            ("strict-only", b"returncode=0"),
            ("execution", b"SYSTEM_NESTED_REFUSED"),
            ("execution", b"SYSTEM_RECOVERY_PASS"),
            ("execution", b"SYSTEM_BURST_PASS allowed=128 denied=128"),
            ("bind", b"EXISTING_STORAGE"),
            ("bind", b"INPUT_MOUNT_LOSS_REFUSED"),
            ("dedicated", b"GATE_BAD_ROOT_REFUSED hearthav-input@alex.service file:/etc"),
            ("dedicated", b"INPUT_DENIED /usr/bin/bash 20"),
            ("dedicated", b"NoNewPrivs:"),
            ("execution", b"CapEff:"),
            ("shield", b"HEARTH-VM-PASS"),
            ("shield", b"Detected virtualization kvm."),
        ):
            with self.subTest(mode=mode, original=original):
                raw = gzip.decompress((LOGS / (mode + ".log.gz")).read_bytes())
                GUEST["check_log"](mode, raw)
                self.assertIn(original, raw)
                with self.assertRaises(ValueError):
                    GUEST["check_log"](mode, raw.replace(original, b"removed", 1))

    def test_receipt_requires_every_boot_and_input(self):
        archive = GUEST["sources"]()
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / "guest"
            shutil.copytree(LOGS, copy)
            for section, key in (("identity", "revision"), ("boots", "dedicated"), ("support", "headers")):
                with self.subTest(section=section):
                    record = json.loads((LOGS / "receipt.json").read_bytes())
                    del record[section][key]
                    (copy / "receipt.json").write_text(json.dumps(record))
                    with self.assertRaises(ValueError):
                        GUEST["validate"](copy, archive)
            shutil.copyfile(LOGS / "receipt.json", copy / "receipt.json")
            shutil.copyfile(LOGS / "bind.log.gz", copy / "dedicated.log.gz")
            with self.assertRaisesRegex(ValueError, "invalid guest log"):
                GUEST["validate"](copy, archive)


if __name__ == "__main__":
    unittest.main()
