"""The C0 discovery denominator and erasure controls are fixed before replay."""

from collections import Counter
from pathlib import Path
import unittest

from public import canonical, context, digest, label, public_bytes, public_cases


class PublicTests(unittest.TestCase):
    def test_public_ledger(self):
        path = Path(__file__).resolve().parents[1] / "fixtures/discovery/transfer-v1.jsonl"
        self.assertEqual(path.read_bytes(), public_bytes())
        rows = public_cases()
        self.assertEqual(len({r["id"] for r in rows}), 12)
        self.assertEqual(Counter(r["expected"] for r in rows), positive_counts())
        for mask, expected in (("-", (1, 3, 0)), ("C", (0, 2, 2)), ("A", (0, 2, 2))):
            subset = [r for r in rows if r["mask"] == mask]
            counts = Counter(r["expected"] for r in subset)
            self.assertEqual(tuple(counts[k] for k in ("positive", "negative", "unknown")), expected)
            for row in subset:
                self.assertNotIn(mask, row["visible"]["facts"])
                self.assertEqual(row["visible"]["may"], ["write"])
            keys = Counter(digest(canonical(r["visible"])) for r in subset)
            self.assertEqual(sorted(keys.values()), [1] * 4 if mask == "-" else [2, 2])

    def test_denial_and_missing_authority_differ(self):
        self.assertEqual(label(dict(C=1, L=1, P=1)), "unknown")
        self.assertEqual(label(dict(C=1, L=1, P=1, A=0)), "positive")
        for coordinate, value in {"C": 0, "P": 0, "L": 0, "A": 1}.items():
            self.assertEqual(label({coordinate: value}), "negative")

    def test_background_transforms(self):
        rows = context()
        self.assertEqual(context(swap=True), [rows[0], rows[2], rows[1], rows[3]])
        self.assertEqual(context(relay=True)[1], dict(rows[0], independent_physical=False))
        for row in context(rename=True)[::3]:
            self.assertEqual((row["pid"], row["lineage_id"]), (202, 44))


def positive_counts():
    return {"positive": 1, "negative": 7, "unknown": 4}
