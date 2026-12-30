"""Fresh regression controls for the independent scorer's parent alias correction."""

import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from challenge import digest, line
from probes import history, ordered_pairs


class ReviewOrdering(unittest.TestCase):
    def test_new_parent_order_twins(self):
        for slot in range(12, 24):
            with self.subTest(graph=slot):
                stream, truth = history(slot)
                frozen = line(truth)
                incoming = stream["events"][-2]
                node = next(n for n in truth["nodes"] if n["id"] == incoming["id"])
                self.assertEqual(len(node["parents"]), 2)
                self.assertEqual(node["parents"], sorted(node["parents"]))
                self.assertEqual(incoming["parents"], node["parents"][::-1])
                incoming["parents"].reverse()
                self.assertEqual(incoming["parents"], node["parents"])
                self.assertEqual(frozen, line(truth))
                incoming["parents"].clear()
                self.assertEqual(frozen, line(truth))

    def test_identical_requests(self):
        previous = json.loads((HERE / "results/probes-v1-failure.json").read_bytes())
        rows = ordered_pairs()
        self.assertEqual(previous["input_sha256"], digest(task for _, task, _ in rows))
        self.assertNotEqual(previous["truth_sha256"], digest(rows))
        self.assertEqual(len(previous["only_differences"]), 12)
        graph = {key: truth for key, _, truth in rows if key[0] == "adapt"}
        for difference in previous["only_differences"]:
            truth = graph[tuple(difference["key"])]
            node = next(n for n in truth["nodes"] if n["id"] == difference["id"])
            self.assertEqual(node["parents"], sorted(difference["expected"]))
            self.assertEqual(node["parents"], difference["received"])


if __name__ == "__main__":
    unittest.main()
