"""Self-check the public C1 history construction, derivations and score controls."""

from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import h8_truth as h8
import h9_truth as h9
from challenge import COUNTS, frozen, line
from score import assess, read_replies


class PublicChallenge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = frozen()
        cls.by_key = {k: (t["args"], r) for k, t, r in cls.rows}
        cls.exact = {k: truth for k, _, truth in cls.rows}

    def test_factorial_and_single_defects(self):
        contexts = set(product(h8.PLANES, h8.ACTIVITIES, h8.IDENTITIES, h8.ARRIVALS, h8.SUPPORT))
        graph = {k[1:] for k in self.by_key if k[0] == "graph"}
        self.assertEqual(graph, contexts)
        paired = set()
        counts = Counter()
        for key, (args, result) in self.by_key.items():
            if key[0] != "defect":
                continue
            kind, context = key[1], key[2:]
            self.assertNotIn(context, paired)
            paired.add(context)
            counts[context[0], context[-1], kind] += 1
            self.assertEqual(result, {"status": "unknown" if kind in
                                      ("generation", "coverage") else "invalid"})
            original, _ = self.by_key[("graph", *context)]
            before, after = original[0], args[0]
            self.assertEqual(before["utc_offset_ns"], after["utc_offset_ns"])
            if kind == "conflict":
                prior = Counter(map(line, before["events"]))
                current = Counter(map(line, after["events"]))
                self.assertFalse(prior - current)
                self.assertEqual(sum((current - prior).values()), 1)
                extra, = (event for event in after["events"] if line(event) not in prior)
                self.assertIn(dict(extra, value=not extra["value"]), before["events"])
                continue
            changes = [(a, b) for a, b in zip(before["events"], after["events"], strict=True)
                       if a != b]
            self.assertEqual(len(changes), 1)
            a, b = changes[0]
            if kind == "generation":
                self.assertEqual(dict(a, subject=[*a["subject"][:2], 0]), b)
            elif kind == "coverage":
                self.assertEqual(dict(a, coverage=None), b)
                self.assertIs(a["value"], False)
            else:
                self.assertEqual(dict(b, deps=[]), a)
                parent, role = b["deps"][0]
                self.assertEqual(role, "sequence")
                self.assertIn([a["op"], parent], self.exact[("graph", *context)]["reach"])
        self.assertEqual(contexts, paired)
        self.assertEqual(counts, {k: 16 for k in product(h8.PLANES, h8.SUPPORT, h8.DEFECTS)})

    def test_identity_and_activities(self):
        slots = {h8.opaque(s, "a"): s for s in range(1024)}
        for key, (_, graph) in self.by_key.items():
            if key[0] != "graph":
                continue
            _, _, activity, identity, arrival, support = key
            reports = {n["op"]: n for n in graph["nodes"] if n["origin"] is not None}
            slot = slots[next(iter(set(reports) & slots.keys()))]
            h, a, b, c, d = (reports[h8.opaque(slot, r)] for r in "habcd")
            self.assertEqual(h["subject"][1] == a["subject"][1], identity in ("reuse", "epoch"))
            self.assertEqual(h["subject"][0] != a["subject"][0], identity == "epoch")
            self.assertEqual(h["subject"][2] == a["subject"][2], identity == "epoch")
            self.assertEqual(h["object"][0] == c["object"][0], identity == "version")
            self.assertNotEqual(h["object"][1], c["object"][1])
            self.assertEqual(b["subject"] != a["subject"], activity == "child")
            self.assertEqual(c["subject"] != b["subject"], activity == "handoff")
            self.assertEqual(d["subject"] != a["subject"], activity == "peer")
            self.assertEqual(b["object"], c["object"])
            self.assertEqual(len(graph["nodes"]), 6 if support == "relay" else 5)
            self.assertEqual(a["arrival_ns"] > b["arrival_ns"] > c["arrival_ns"],
                             arrival == "reversed")
            self.assertEqual(d["event_ns"] == c["event_ns"], arrival == "concurrent")
            self.assertGreaterEqual(c["arrival_ns"], d["arrival_ns"] - 1)
            if arrival == "cutoff":
                offset = self.by_key[key][0][0]["utc_offset_ns"]
                newest = max(n["arrival_ns"] for n in graph["nodes"])
                self.assertEqual(newest + offset, (c["bin"] + 1) * h8.MINUTE + h8.GRACE)

    def test_graph_fields_order_and_timing(self):
        late = 0
        for key, (args, truth) in self.by_key.items():
            if key[0] not in ("graph", "timing"):
                continue
            stream, = args
            events = stream["events"]
            offset = stream["utc_offset_ns"]
            self.assertEqual(set(stream), {"events", "utc_offset_ns"})
            self.assertEqual(events, sorted(events, key=lambda e: e["arrival_ns"]))
            nodes = {n["id"]: n for n in truth["nodes"]}
            self.assertEqual(len(nodes), len(events))
            direct = set()
            for event in events:
                node = nodes[event["id"]]
                self.assertEqual({k: v for k, v in node.items()
                                  if k not in ("roots", "bin", "ready_bin")},
                                 {k: v for k, v in event.items() if k != "deps"})
                direct.update((p, kind, event["op"]) for p, kind in event["deps"])
                self.assertEqual((event["phase"], event["fact"]), h8.PLANES[event["plane"]])
                self.assertLessEqual(event["subject"][2], event["event_ns"])
                self.assertLessEqual(event["event_ns"], event["arrival_ns"])
                self.assertLessEqual(event["coverage"][0], event["event_ns"])
                self.assertLess(event["event_ns"], event["coverage"][1])
                roots = ([nodes[p]["origin"] for p in event["parents"]] if event["parents"]
                         else [event["origin"]])
                self.assertEqual(node["roots"], roots)
                expected_bin = (event["event_ns"] + offset) // h8.MINUTE
                ready = max(expected_bin, (event["arrival_ns"] + offset - h8.GRACE - 1) // h8.MINUTE)
                self.assertEqual((node["bin"], node["ready_bin"]), (expected_bin, ready))
                self.assertEqual(node["id"] in truth["late"], ready > expected_bin)
                late += int(ready > expected_bin)
            self.assertEqual(sorted(direct), list(map(tuple, truth["edges"])))
            closure = {(a, b) for a, _, b in direct}
            while True:
                extended = closure | {(a, d) for a, b in closure for c, d in closure if b == c}
                if extended == closure:
                    break
                closure = extended
            self.assertTrue(all(a != b for a, b in closure))
            self.assertEqual(sorted(closure), list(map(tuple, truth["reach"])))
        self.assertEqual(late, 24)

    def test_ordered_derivations_and_masked_views(self):
        syntax = h9.programs(2)
        self.assertEqual(len(set(map(line, syntax))), 885)
        self.assertEqual([len(h9.programs(d)) for d in range(3)], [3, 21, 885])
        self.assertEqual([sum(len(list(h9.executions(p))) for p in h9.programs(d))
                          for d in range(3)], [3, 30, 2163])
        visibility = defaultdict(set)
        for number, program in enumerate(syntax):
            derivations = list(h9.executions(program))
            choices = {tuple(p) for p, _ in derivations}
            self.assertEqual(len(choices), len(derivations))
            self.assertEqual(self.by_key["unsupported", number], ([["unsupported", program]], None))
            self.assertEqual(self.exact["may", number],
                             sorted({e for _, run in derivations for e in run}))
            for k, (bits, run) in enumerate(derivations):
                self.assertEqual(self.by_key["execution", number, k], ([program, bits], run))
                for group in ("full", "hidden"):
                    args, expected = self.by_key[group, number, k]
                    self.assertEqual(expected, [e for e in run if group == "full" or e == "read"])
                    self.assertEqual(args, [[{"phase": "completed", "effect": e} for e in expected]])
                    visibility[line(args)].add(line(expected))
        self.assertTrue(all(len(outputs) == 1 for outputs in visibility.values()))
        pair = syntax.index(["branch", "skip", "write"])
        self.assertEqual(self.exact["may", pair], ["write"])
        self.assertEqual(self.exact["full", pair, 0], [])
        self.assertEqual(self.exact["full", pair, 1], ["write"])
        self.assertEqual(self.by_key["hidden", pair, 1], self.by_key["full", pair, 0])

    def test_negative_controls_and_shape(self):
        correct = assess(self.rows, self.exact)
        self.assertTrue(correct["all_exact"])
        self.assertEqual(correct["exact"], COUNTS)
        invalid = dict(self.exact)
        for key in invalid:
            if key[0] == "graph":
                invalid[key] = {"status": "ok", "nodes": [], "edges": [], "reach": [], "late": []}
            if key[0] == "may":
                invalid[key] = ["read", "write"]
        control = assess(self.rows, invalid)
        self.assertFalse(control["all_exact"])
        self.assertEqual(control["exact"]["graph"], 0)
        self.assertLess(control["exact"]["may"], 885)
        key = next(k for k in self.exact if k[0] == "graph")
        changed = deepcopy(self.exact[key])
        changed["nodes"][0]["value"] = int(changed["nodes"][0]["value"])
        self.assertNotEqual(line(changed), line(self.exact[key]))
        rows = [(("one",), {}, None)]
        for data in (b"", b"null", b"null\nfalse\n", b'{"a":0,"a":1}\n', b"NaN\n", b" null\n"):
            with self.assertRaises(ValueError):
                read_replies(rows, b"{}\n", data, sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            read_replies(rows, b"{}\n", b"null\n", "0" * 64)


if __name__ == "__main__":
    unittest.main()
