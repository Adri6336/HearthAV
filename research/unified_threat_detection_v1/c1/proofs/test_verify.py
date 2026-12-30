#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Offline controls for the C1 proof inventory. These do not check a proof."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify


def example():
    """Small metadata fixture, using the release format's distinct name and expression spaces."""
    rows = [{"meta": {"lean": {"githash": "test"}, "format": {"version": "3.1.0"}}}]
    for idx, (parent, segment) in enumerate((
        (0, "Quot"), (1, "mk"), (1, "lift"), (1, "ind"),
        (0, "UTD"), (5, "H8"), (6, "statement"), (6, "Statement"), (0, "propext"),
    ), 1):
        rows.append({"in": idx, "str": {"pre": parent, "str": segment}})
    for idx, kind in enumerate(("type", "ctor", "lift", "ind"), 1):
        rows.append({"quot": {"kind": kind, "name": idx}})
    rows.extend([
        {"axiom": {"name": 9, "isUnsafe": False}},
        {"ie": 1, "const": {"name": 8, "us": []}},
        {"ie": 2, "lam": {}},
        {"thm": {"name": 7, "type": 1, "value": 2, "levelParams": []}},
    ])
    return rows


class TestInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hp, cls.lock = verify.host_tools()

    def parse(self, rows, count=3):
        data = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
        config = {"theorem_names": ["UTD.H8.statement"], "permitted_axioms": ["propext"]}
        return verify.inventory(self.hp, data, config, "test", count)

    def test_quotient_bundle_and_axiom_counts(self):
        self.assertEqual(self.parse(example()), {"UTD.H8.statement": "UTD.H8.Statement"})
        with self.assertRaisesRegex(ValueError, "counts"):
            self.parse(example(), 5)

    def test_valid_prefix_without_target(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            self.parse(example()[:-1], 2)

    def test_opaque_declaration_needs_a_safe_body_and_its_own_count(self):
        item = {"isUnsafe": False, "name": 5, "type": 1, "value": 2}
        rows = example() + [{"opaque": item}]
        self.parse(rows, 4)
        with self.assertRaisesRegex(ValueError, "counts"):
            self.parse(rows, 3)
        for change in ({"isUnsafe": True}, {"value": 99}, {"name": 7}, {"type": False}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "opaque"):
                self.parse(example() + [{"opaque": item | change}], 4)
        with self.assertRaisesRegex(ValueError, "unrecognized"):
            self.parse(example() + [{"newDeclaration": item}])

    def test_misdirected_duplicated_or_incomplete_target(self):
        for name, value in (("type", 2), ("value", 99), ("levelParams", [1])):
            rows = example()
            rows[-1]["thm"][name] = value
            with self.subTest(field=name), self.assertRaises(ValueError):
                self.parse(rows)
        with self.assertRaises(ValueError):
            self.parse(example() + example()[-1:], 4)

    def test_unsafe_axiom_and_wrong_name(self):
        rows = example()
        rows[-4]["axiom"]["isUnsafe"] = True
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.parse(rows)
        rows = example()
        rows[8]["str"]["str"] = "Other"
        with self.assertRaisesRegex(ValueError, "mistyped"):
            self.parse(rows)

    def test_quotient_prefix(self):
        with self.assertRaisesRegex(ValueError, "quotient"):
            self.parse([r for r in example() if r.get("quot", {}).get("kind") != "ind"])

    def test_binds_all_source_bytes(self):
        files, cfg = verify.sources(self.hp, self.lock)
        first = json.loads(verify.pinned(verify.HERE / "receipt.json",
                                         "68cf0a96ba4382cc8b0f25b669a1f218d4087375"))
        record = json.loads((verify.HERE / "receipt-v2.json").read_bytes())
        self.assertEqual(first["driver_sha256"], "fc7b9f82f5a41902c44401fddd6fe76c9b47a742eb5c4fb557092d2bb9836296")
        self.assertEqual(record, first | {"driver_sha256": record["driver_sha256"]})
        self.assertEqual(record["sha256"], {k: verify.sha(v) for k, v in files.items()})
        self.assertEqual(record["claims"], {t: verify.claim(t) for t in cfg["theorem_names"]})
        self.assertEqual(record["driver_sha256"], verify.sha(Path(verify.__file__).read_bytes()))
        self.assertEqual(record["proofs_revision"], verify.PROOFS)
        self.assertEqual(record["claims_revision"], verify.SPEC)
        self.assertEqual(record["lean_commit"], self.lock["lean_commit"])
        self.assertEqual(record["permitted_axioms"], cfg["permitted_axioms"])
        self.assertTrue(record["sandboxed"])
        self.assertEqual(record["verdict"], "accepted")
        self.assertEqual(record["steps"], dict.fromkeys(self.hp.STEPS, "success"))
        self.assertEqual(record["kernels"], dict.fromkeys(self.hp.KERNELS, "success"))
        self.assertEqual(record["lean4lean_declarations"], 769)
        self.assertEqual(record["standalone_replay"], "success")
        self.assertEqual(record["export_sha256"], "8d089e466523a3af84ef0abe2b6215d780c72dfd4f79a35489bcfe0304300e7e")


if __name__ == "__main__":
    unittest.main()
