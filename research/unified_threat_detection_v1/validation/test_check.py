"""Challenge the post-C1 grader with small known answers and incorrect implementations."""

from itertools import permutations
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check


class Boundaries(unittest.TestCase):
    def test_acyclic_total_from_all_topological_orders(self):
        # Every DAG admits some ordering, and all forward-edge subsets are DAGs.
        graphs = set()
        for order in permutations(range(4)):
            pairs = [(i, j) for i in order for j in order if order.index(i) < order.index(j)]
            for mask in range(64):
                graphs.add(frozenset(edge for k, edge in enumerate(pairs) if mask & (1 << k)))
        self.assertEqual(len(graphs), 543)
        self.assertTrue(all(not any(i == j for i, j in check.closure(edges)) for edges in graphs))

    def test_diagonal_and_nonlocal_cycles(self):
        for edges in ([(1, 1)], [(0, 2), (2, 3), (3, 0)]):
            mask = sum(1 << (4 * i + j) for i, j in edges)
            for attribution in (False, True):
                _, expected = check.graph(mask, attribution)
                self.assertEqual(expected, {"status": "invalid"})
                with self.assertRaises(ValueError):
                    check.exact(mask, {"status": "ok"}, expected)

    def test_dependency_and_attribution_stay_distinct(self):
        # 0 and 1 feed 2, which feeds 3.
        mask = (1 << 2) | (1 << 6) | (1 << 11)
        stream, actual = check.graph(mask, False)
        self.assertIn(["op1", "op3"], actual["reach"])
        self.assertNotIn(["op1", "sequence", "op3"], actual["edges"])
        stream["events"][0]["subject"].clear()
        self.assertEqual(actual["nodes"][3]["subject"], ["epoch", 17, 12])
        _, relay = check.graph(mask, True)
        self.assertEqual(relay["nodes"][3]["roots"], ["source0", "source1"])
        self.assertEqual(relay["reach"], [])
        for expected, wrong in ((actual, dict(actual, reach=[])), (relay, dict(relay, edges=actual["edges"]))):
            with self.assertRaises(ValueError):
                check.exact(mask, wrong, expected)
        bad = dict(relay["nodes"][3], roots=["source0"])
        with self.assertRaises(ValueError):
            check.exact(mask, bad, relay["nodes"][3])

    def test_malformed_choice_and_order_are_detected(self):
        tree = ["seq", "write", "read"]
        runs = [([], ["write", "read"])]
        with self.assertRaisesRegex(ValueError, r"choices=\(0,\)"):
            check.check_tree(0, tree, runs, lambda *_: ["write", "read"],
                             lambda rows: [row["effect"] for row in rows])
        with self.assertRaisesRegex(ValueError, "mask=3"):
            check.check_tree(0, tree, runs, lambda *_: ["write", "read"],
                             lambda rows: [row["effect"] for row in reversed(rows)])

    def test_json_types_are_distinct(self):
        for a, b in ((True, 1), (1, 1.0), (None, []), (["write", "write"], ["write"])):
            with self.assertRaises(ValueError):
                check.exact("type", a, b)


if __name__ == "__main__":
    unittest.main()
