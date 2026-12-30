"""Check stress sizes, coverage, repeatability and valid simple twins."""

import json
import unittest

import stress
from wire import answer, digest


class StressTests(unittest.TestCase):
    def test_registered_batches(self):
        seen = set()
        for adapter in ("H8", "H9"):
            for kib in (96, 128, 256):
                for shape in ("stress", "simple"):
                    for i in (0, 9, 10, 109):
                        data = stress.fixture(adapter, kib, shape, i)
                        self.assertEqual(len(data), kib * 1024)
                        self.assertEqual(data, stress.fixture(adapter, kib, shape, i))
                        self.assertLess(len(data) - len(data.rstrip(b" ")), 512)
                        self.assertNotIn(digest(data), seen)
                        seen.add(digest(data))
                        if i == 10:
                            row, elapsed, rss = stress.replay(data)
                            self.assertGreater(min(elapsed, rss), 0)
                            self.assertEqual(row["requests"], len(json.loads(data)))
        self.assertEqual(len(seen), 48)

    def test_stress_shape(self):
        batch = json.loads(stress.fixture("H8", 96, "stress", 8))
        stream = batch[0]["args"][0]
        result = answer(batch[0])
        self.assertEqual(len(stream["events"]) - len(result["nodes"]), 16)
        self.assertEqual(len(result["edges"]), 48)
        self.assertEqual(sum(bool(n["parents"]) for n in result["nodes"]), 12)
        self.assertTrue(all(n["roots"] for n in result["nodes"]))
        twin = json.loads(stress.fixture("H8", 96, "simple", 8))
        self.assertEqual(len(twin[0]["args"][0]["events"]), len(stream["events"]))
        self.assertEqual(answer(twin[0])["edges"], [])
        nested = json.loads(stress.fixture("H9", 96, "stress", 1))
        self.assertEqual(answer(nested[0]), ["read", "write"])
        self.assertEqual(answer(nested[1]), ["write", "write"])
        self.assertEqual(answer(nested[2]), ["write", "write"])
